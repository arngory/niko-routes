module github.com/arngory/niko-routes

go 1.26.0

toolchain go1.27.4

// The .srs files are written and read back with the rule-set code of the
// Niko fork of sing-box, the core the client runs, at a fixed commit of its
// niko branch (arngory/sing-box 5e1df979438e9002076bcbb8d98d144819593928).
replace github.com/sagernet/sing-box => github.com/arngory/sing-box v1.14.5-0.20261205070936-5e1df979438e

require (
	github.com/sagernet/sing v0.9.7-0.20261130041537-fdbcdfd4788f
	github.com/sagernet/sing-box v1.14.7
	go.yaml.in/yaml/v3 v3.0.5
	go4.org/netipx v0.0.0-20231129151722-fdeea329fbba
	golang.org/x/crypto v0.58.0
	golang.org/x/net v0.61.0
)

require (
	github.com/miekg/dns v1.1.72 // indirect
	golang.org/x/mod v0.41.0 // indirect
	golang.org/x/sync v0.24.0 // indirect
	golang.org/x/sys v0.49.0 // indirect
	golang.org/x/text v0.43.0 // indirect
	golang.org/x/tools v0.51.0 // indirect
)
