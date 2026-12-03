// Copyright (c) 2026 Brandon Miller-Mumford.
// Licensed under the MIT License; see LICENSE.

package gossip

import (
	"log"
	"os"
	"strings"
)

// debugLogger provides conditional debug logging for swarm gossip subsystems.
// Enabled by setting the DEBUG environment variable to a comma-separated
// list of subsystem names (e.g., "swarm.gossip.peer,swarm.gossip.hypercube").
// Use "swarm.gossip.*" to enable all of them.
type debugLogger struct {
	name    string
	enabled bool
	logger  *log.Logger
}

var debugEnabled = parseDebugEnv()

func parseDebugEnv() map[string]bool {
	env := os.Getenv("DEBUG")
	if env == "" {
		return nil
	}
	m := make(map[string]bool)
	for _, s := range strings.Split(env, ",") {
		m[strings.TrimSpace(s)] = true
	}
	return m
}

func isDebugEnabled(name string) bool {
	if debugEnabled == nil {
		return false
	}
	if debugEnabled["swarm.gossip.*"] || debugEnabled["*"] {
		return true
	}
	// Check exact match and parent prefixes
	if debugEnabled[name] {
		return true
	}
	parts := strings.Split(name, ".")
	for i := len(parts) - 1; i > 0; i-- {
		prefix := strings.Join(parts[:i], ".") + ".*"
		if debugEnabled[prefix] {
			return true
		}
	}
	return false
}

func newDebug(name string) *debugLogger {
	return &debugLogger{
		name:    name,
		enabled: isDebugEnabled(name),
		logger:  log.New(os.Stderr, "["+name+"] ", log.LstdFlags),
	}
}

// Printf logs a formatted message if this subsystem is enabled.
func (d *debugLogger) Printf(format string, args ...interface{}) {
	if d.enabled {
		d.logger.Printf(format, args...)
	}
}

// Package-level debug loggers for each subsystem.
var (
	dbgHypercube = newDebug("swarm.gossip.hypercube")
	dbgPeer      = newDebug("swarm.gossip.peer")
)
