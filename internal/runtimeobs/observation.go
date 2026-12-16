// Package runtimeobs collects bounded process evidence without reading process memory.
package runtimeobs

import (
	"context"
	"time"
)

type Observation struct {
	SchemaVersion            int       `json:"schema_version"`
	Mode                     string    `json:"mode"`
	StartedAt                time.Time `json:"started_at"`
	FinishedAt               time.Time `json:"finished_at"`
	ExecutableSHA256         string    `json:"executable_sha256"`
	LibrarySHA256            []string  `json:"library_sha256,omitempty"`
	UnreadableLibraries      int       `json:"unreadable_libraries,omitempty"`
	MappingFingerprints      []string  `json:"mapping_fingerprints,omitempty"`
	MmapEvents               *uint64   `json:"mmap_events,omitempty"`
	LibraryCollectionLimited bool      `json:"library_collection_limited,omitempty"`
}

type Options struct {
	PID            int
	Mode           string
	Duration       time.Duration
	HashLibraries  bool
	ExecutablePins map[int]string
}

func Observe(ctx context.Context, options Options) (Observation, error) {
	return observe(ctx, options)
}
