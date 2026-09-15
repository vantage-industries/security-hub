// Command ouiimport loads IEEE OUI registry CSV files into the oui_vendors table, replacing
// the seeded lab-vendor subset with the full registry.
//
// The operator downloads oui.csv (MA-L), mam.csv (MA-M) and oui36.csv (MA-S) from
// standards-oui.ieee.org themselves and points this tool at the local files. The tool never
// fetches anything over the network: CLAUDE.md §14 forbids it, and the appliance this feeds
// may have no internet at all.
//
// Usage: ouiimport [-db securityhub.db] <csv-file> [...]
package main

import (
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	gormlogger "gorm.io/gorm/logger"

	"security-hub/internal/config"
	"security-hub/internal/database"
	"security-hub/internal/models"
)

// upsertBatchSize keeps each INSERT well under SQLite's bound-variable limit while still
// amortising the per-statement cost over the ~35k rows of a full MA-L file.
const upsertBatchSize = 500

// registryPrefixLen maps an IEEE registry name to its prefix length in bits — and thereby to
// the exact hex-digit length (bits / 4) an Assignment in that registry must have.
var registryPrefixLen = map[string]int{
	models.RegistryMAL: 24,
	models.RegistryMAM: 28,
	models.RegistryMAS: 36,
}

func main() {
	if err := run(); err != nil {
		slog.Error("oui import failed", "error", err)
		os.Exit(1)
	}
}

func run() error {
	dbPath := flag.String("db", "", "database path (default: database.path from config)")
	flag.Usage = func() {
		fmt.Fprintln(flag.CommandLine.Output(), "usage: ouiimport [-db securityhub.db] <csv-file> [...]")
		flag.PrintDefaults()
	}
	flag.Parse()

	files := flag.Args()
	if len(files) == 0 {
		flag.Usage()
		return errors.New("no CSV files given")
	}

	path := *dbPath
	if path == "" {
		cfg, err := config.Load()
		if err != nil {
			return err
		}
		path = cfg.Database.Path
	}

	db, err := database.Open(path, gormlogger.Discard)
	if err != nil {
		return err
	}
	defer func() { _ = database.Close(db) }()

	if err := database.Migrate(db); err != nil {
		return err
	}

	totalImported := 0
	for _, file := range files {
		read, imported, skipped, err := importFile(db, file)
		if err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
		slog.Info("file imported",
			"file", file, "rows_read", read, "imported", imported, "skipped", skipped)
		totalImported += imported
	}

	if totalImported == 0 {
		return errors.New("no rows imported from any file")
	}
	slog.Info("oui import complete", "files", len(files), "imported", totalImported)
	return nil
}

// importFile upserts every valid row of one IEEE registry CSV. The upsert targets the
// composite key (prefix, prefix_len) — prefix alone is ambiguous, since an MA-S assignment
// shares its leading characters with the MA-L block it is carved from — and updates vendor
// and registry so a re-run refreshes stale names instead of failing on the existing rows.
func importFile(db *gorm.DB, path string) (read, imported, skipped int, err error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, 0, 0, err
	}
	defer func() { _ = f.Close() }()

	r := csv.NewReader(f)
	r.FieldsPerRecord = -1 // field count is validated per row in VendorFromRecord

	header, err := r.Read()
	if err != nil {
		return 0, 0, 0, fmt.Errorf("read header: %w", err)
	}
	// The header check is what rejects a wrong file wholesale (a dhcp lease dump, a
	// semicolon-separated export) before its every row is counted as "skipped". IEEE serves
	// these files with a UTF-8 BOM, which encoding/csv leaves glued to the first field.
	if len(header) < 2 ||
		strings.TrimPrefix(header[0], "\ufeff") != "Registry" || header[1] != "Assignment" {
		return 0, 0, 0, fmt.Errorf("not an IEEE registry CSV: header %q", header)
	}

	var vendors []models.OUIVendor
	for {
		record, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return read, 0, skipped, fmt.Errorf("row %d: %w", read+2, err)
		}
		read++

		vendor, err := VendorFromRecord(record)
		if err != nil {
			skipped++
			slog.Warn("row skipped", "file", path, "row", read+1, "error", err)
			continue
		}
		vendors = append(vendors, vendor)
	}

	if len(vendors) > 0 {
		err := db.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "prefix"}, {Name: "prefix_len"}},
			DoUpdates: clause.AssignmentColumns([]string{"vendor", "registry"}),
		}).CreateInBatches(vendors, upsertBatchSize).Error
		if err != nil {
			return read, 0, skipped, fmt.Errorf("upsert: %w", err)
		}
	}
	return read, len(vendors), skipped, nil
}

// VendorFromRecord maps one IEEE CSV data row (Registry, Assignment, Organization Name,
// Organization Address) to an OUIVendor.
//
// The assignment is lowercased into the resolver's normal form: mock.OUIResolver slices a
// NormalizeMAC'd (lowercase) address by character offset and compares it to Prefix directly,
// so any other casing would never match. An assignment whose length does not match its
// registry is rejected rather than repaired — a truncated MA-S stored as 24 bits would
// shadow the legitimate MA-L block it sits inside.
func VendorFromRecord(record []string) (models.OUIVendor, error) {
	if len(record) < 3 {
		return models.OUIVendor{}, fmt.Errorf("row has %d fields, want at least 3", len(record))
	}

	registry := strings.TrimSpace(record[0])
	bits, ok := registryPrefixLen[registry]
	if !ok {
		return models.OUIVendor{}, fmt.Errorf("unknown registry %q", registry)
	}

	assignment := strings.ToLower(strings.TrimSpace(record[1]))
	if len(assignment) != bits/4 {
		return models.OUIVendor{}, fmt.Errorf("%s assignment %q has %d hex digits, want %d",
			registry, assignment, len(assignment), bits/4)
	}
	for _, r := range assignment {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return models.OUIVendor{}, fmt.Errorf("assignment %q is not hex", record[1])
		}
	}

	vendor := strings.TrimSpace(record[2])
	if vendor == "" {
		return models.OUIVendor{}, fmt.Errorf("empty organization name for assignment %q", assignment)
	}

	return models.OUIVendor{
		Prefix:    assignment,
		PrefixLen: bits,
		Vendor:    vendor,
		Registry:  registry,
	}, nil
}
