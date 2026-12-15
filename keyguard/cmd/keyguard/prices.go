package main

import kg "keyguard"

func sakanaPrices(ultra kg.Price) map[string]kg.Price {
	return map[string]kg.Price{
		"fugu-max-v2.0": {InPerM: 1, OutPerM: 4.5}, "fugu-max": {InPerM: 1, OutPerM: 4.5},
		"fugu-max-v1.0":   {InPerM: 2, OutPerM: 6},
		"fugu-ultra-v2.0": ultra, "fugu-ultra": ultra, "fugu-ultra-v1.0": ultra, "fugu-ultra-v1.1": ultra,
		"sakana-namazu-v1.0": {InPerM: 0.95, OutPerM: 4}, "sakana-namazu": {InPerM: 0.95, OutPerM: 4},
		"fugu": {InPerM: 10, OutPerM: 45}, "fugu-cyber-v1.0": {InPerM: 10, OutPerM: 45}, "fugu-cyber": {InPerM: 10, OutPerM: 45},
	}
}
