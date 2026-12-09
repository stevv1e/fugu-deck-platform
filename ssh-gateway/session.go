package sshgateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const interactiveIdle = 30 * time.Minute

type interactiveSession struct {
	client  *ssh.Client
	session *ssh.Session
	stdin   io.WriteCloser
	chunks  chan []byte
	done    chan error
	mu      sync.Mutex
	last    time.Time
}

type channelWriter struct{ chunks chan<- []byte }

func (w channelWriter) Write(p []byte) (int, error) {
	data := append([]byte(nil), p...)
	w.chunks <- data
	return len(p), nil
}

func (r *SSHRunner) startInteractive(ctx context.Context, s Server, principal string) (*interactiveSession, error) {
	client, err := r.connect(ctx, s, principal, true)
	if err != nil {
		return nil, err
	}
	sess, err := client.NewSession()
	if err != nil {
		client.Close()
		return nil, fmt.Errorf("сессия SSH: %w", err)
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		sess.Close()
		client.Close()
		return nil, fmt.Errorf("stdin SSH: %w", err)
	}
	interactive := &interactiveSession{
		client: client, session: sess, stdin: stdin, chunks: make(chan []byte, 256), done: make(chan error, 1), last: time.Now(),
	}
	writer := channelWriter{chunks: interactive.chunks}
	sess.Stdout, sess.Stderr = writer, writer
	modes := ssh.TerminalModes{ssh.ECHO: 0, ssh.TTY_OP_ISPEED: 14400, ssh.TTY_OP_OSPEED: 14400}
	if err := sess.RequestPty("xterm-256color", 40, 120, modes); err != nil {
		interactive.closeLocked()
		return nil, fmt.Errorf("PTY SSH: %w", err)
	}
	if err := sess.Shell(); err != nil {
		interactive.closeLocked()
		return nil, fmt.Errorf("shell SSH: %w", err)
	}
	go func() { interactive.done <- sess.Wait() }()
	return interactive, nil
}

func (s *interactiveSession) closeLocked() {
	if s.session != nil {
		s.session.Close()
	}
	if s.client != nil {
		s.client.Close()
	}
}

func (r *SSHRunner) closeIdleInteractive() {
	cutoff := time.Now().Add(-interactiveIdle)
	r.sessions.Range(func(key, value any) bool {
		session := value.(*interactiveSession)
		session.mu.Lock()
		if session.last.Before(cutoff) {
			session.closeLocked()
			r.sessions.Delete(key)
		}
		session.mu.Unlock()
		return true
	})
}

func marker() (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	return "__FUGU_" + hex.EncodeToString(value[:]) + "__", nil
}

func (s *interactiveSession) run(ctx context.Context, command string, maxOutput int) (Result, error) {
	var res Result
	mark, err := marker()
	if err != nil {
		return res, err
	}
	payload := command
	if payload != "" {
		payload += "; "
	}
	payload += fmt.Sprintf("__fugu_rc=$?; printf '\\n%s;%%s;%%s\\n' \"$__fugu_rc\" \"$PWD\"\n", mark)
	if _, err := io.WriteString(s.stdin, payload); err != nil {
		return res, fmt.Errorf("запись в SSH shell: %w", err)
	}
	out := &capped{limit: maxOutput}
	var tail []byte
	for {
		select {
		case data := <-s.chunks:
			out.Write(data)
			tail = append(tail, data...)
			if len(tail) > 8192 {
				tail = tail[len(tail)-8192:]
			}
			start := bytes.Index(tail, []byte(mark+";"))
			if start < 0 {
				continue
			}
			end := bytes.IndexByte(tail[start:], '\n')
			if end < 0 {
				continue
			}
			end += start
			line := string(tail[start:end])
			parts := strings.SplitN(line, ";", 3)
			if len(parts) != 3 {
				return res, errors.New("некорректный маркер SSH shell")
			}
			res.ExitCode, _ = strconv.Atoi(parts[1])
			res.Cwd = parts[2]
			res.Stdout = strings.ReplaceAll(out.buf.String(), line+"\r\n", "")
			res.Stdout = strings.ReplaceAll(res.Stdout, line+"\n", "")
			res.Truncated = out.over
			return res, nil
		case err := <-s.done:
			res.Stdout = out.buf.String()
			res.Truncated = out.over
			if err == nil {
				err = errors.New("SSH shell завершена")
			}
			return res, err
		case <-ctx.Done():
			res.TimedOut = true
			res.ExitCode = -1
			res.Stdout = out.buf.String()
			res.Truncated = out.over
			return res, nil
		}
	}
}

func (r *SSHRunner) RunSession(ctx context.Context, s Server, principal, sessionID, command string) (Result, error) {
	var res Result
	if sessionID == "" || len(sessionID) > 128 {
		return res, errors.New("некорректный session_id")
	}
	r.closeIdleInteractive()
	key := principal + "\x00" + s.ID + "\x00" + sessionID
	value, ok := r.sessions.Load(key)
	if !ok {
		started, err := r.startInteractive(ctx, s, principal)
		if err != nil {
			return res, err
		}
		value = started
		r.sessions.Store(key, value)
	}
	session := value.(*interactiveSession)
	session.mu.Lock()
	defer session.mu.Unlock()
	session.last = time.Now()
	ctx, cancel := context.WithTimeout(ctx, r.Timeout)
	defer cancel()
	start := time.Now()
	res, err := session.run(ctx, command, r.MaxOutput)
	res.Millis = time.Since(start).Milliseconds()
	res.SessionID = sessionID
	if err != nil || res.TimedOut {
		session.closeLocked()
		r.sessions.Delete(key)
	}
	return res, err
}
