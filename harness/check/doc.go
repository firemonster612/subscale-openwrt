// Package check holds the integration checks: each `tsharness <name>check`
// subcommand runs the C program test/<dir>/<name>check.c against Go's pinned
// reference implementation and reports PASS lines or an error. A check registers
// with registerModes (modes.go), which names every argument it accepts; tlsmemorycheck,
// whose one argument is a binary path, registers directly.
package check
