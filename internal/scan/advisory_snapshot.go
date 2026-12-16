package scan

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
)

// Write one record at a time so large feeds do not require a second, serialized
// copy of the full snapshot in memory.
func writeAdvisorySnapshot(ctx context.Context, output io.Writer, db advisoryDB) error {
	metadata := struct {
		*advisoryDB
		Advisories []advisory `json:"advisories,omitempty"`
	}{advisoryDB: &db}
	header, err := json.Marshal(metadata)
	if err != nil {
		return err
	}
	buffer := bufio.NewWriterSize(output, 128<<10)
	prefix := string(header[:len(header)-1]) + ",\"advisories\":["
	if _, err := buffer.WriteString(prefix); err != nil {
		return err
	}
	size := int64(len(prefix) + len("]}\n"))
	for i := range db.Advisories {
		if err := ctx.Err(); err != nil {
			return err
		}
		record, err := json.Marshal(&db.Advisories[i])
		if err != nil {
			return err
		}
		if i > 0 {
			if err := buffer.WriteByte(','); err != nil {
				return err
			}
			size++
		}
		size += int64(len(record))
		if size > maxAdvisoryBytes {
			return errors.New("normalized advisory database exceeds the size limit")
		}
		if _, err := buffer.Write(record); err != nil {
			return err
		}
	}
	if _, err := buffer.WriteString("]}\n"); err != nil {
		return err
	}
	return buffer.Flush()
}
