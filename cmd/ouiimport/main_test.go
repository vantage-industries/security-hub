package main

import (
	"os"
	"path/filepath"
	"testing"

	gormlogger "gorm.io/gorm/logger"

	"security-hub/internal/database"
	"security-hub/internal/models"
)

func TestVendorFromRecord(t *testing.T) {
	tests := []struct {
		name    string
		record  []string
		want    models.OUIVendor
		wantErr bool
	}{
		{
			name:   "MA-L lowercased to the resolver's normal form",
			record: []string{"MA-L", "D8EB97", "TRENDnet, Inc.", "20675 Manhattan Place Torrance CA US"},
			want:   models.OUIVendor{Prefix: "d8eb97", PrefixLen: 24, Vendor: "TRENDnet, Inc.", Registry: "MA-L"},
		},
		{
			name:   "MA-M with 7 hex digits",
			record: []string{"MA-M", "8C1F64A", "Some Medium Org", "Somewhere"},
			want:   models.OUIVendor{Prefix: "8c1f64a", PrefixLen: 28, Vendor: "Some Medium Org", Registry: "MA-M"},
		},
		{
			name:   "MA-S with 9 hex digits",
			record: []string{"MA-S", "70B3D5FFE", "Some Small Org", "Elsewhere"},
			want:   models.OUIVendor{Prefix: "70b3d5ffe", PrefixLen: 36, Vendor: "Some Small Org", Registry: "MA-S"},
		},
		{
			name:    "assignment length not matching the registry",
			record:  []string{"MA-S", "70B3D5", "Truncated MA-S", ""},
			wantErr: true,
		},
		{
			name:    "unknown registry",
			record:  []string{"CID", "D8EB97", "Company ID block", ""},
			wantErr: true,
		},
		{
			name:    "non-hex assignment",
			record:  []string{"MA-L", "D8EB9G", "Bad hex", ""},
			wantErr: true,
		},
		{
			name:    "too few fields",
			record:  []string{"MA-L", "D8EB97"},
			wantErr: true,
		},
		{
			name:    "empty organization name",
			record:  []string{"MA-L", "D8EB97", "   ", ""},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := VendorFromRecord(tt.record)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("VendorFromRecord(%v) = %+v, want error", tt.record, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("VendorFromRecord(%v): %v", tt.record, err)
			}
			if got != tt.want {
				t.Fatalf("VendorFromRecord(%v) = %+v, want %+v", tt.record, got, tt.want)
			}
		})
	}
}

// csvFixture is shaped like a real IEEE download: BOM, header, a quoted organisation name
// with an embedded comma, and one row whose assignment length is wrong for its registry.
const csvFixture = "\ufeff" + `Registry,Assignment,Organization Name,Organization Address
MA-L,D8EB97,"TRENDnet, Inc.","20675 Manhattan Place Torrance CA US"
MA-S,70B3D5FFE,Some Small Org,Elsewhere
MA-S,70B3D5,Truncated Assignment,Nowhere
`

func TestImportFile(t *testing.T) {
	dir := t.TempDir()
	csvPath := filepath.Join(dir, "oui.csv")
	if err := os.WriteFile(csvPath, []byte(csvFixture), 0o600); err != nil {
		t.Fatal(err)
	}

	db, err := database.Open(filepath.Join(dir, "test.db"), gormlogger.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close(db) }()
	if err := database.Migrate(db); err != nil {
		t.Fatal(err)
	}

	read, imported, skipped, err := importFile(db, csvPath)
	if err != nil {
		t.Fatalf("importFile: %v", err)
	}
	if read != 3 || imported != 2 || skipped != 1 {
		t.Fatalf("read/imported/skipped = %d/%d/%d, want 3/2/1", read, imported, skipped)
	}

	var row models.OUIVendor
	if err := db.Where("prefix = ? AND prefix_len = ?", "d8eb97", 24).First(&row).Error; err != nil {
		t.Fatalf("imported MA-L row not found: %v", err)
	}
	if row.Vendor != "TRENDnet, Inc." || row.Registry != models.RegistryMAL {
		t.Fatalf("row = %+v, want the quoted organisation name and MA-L registry", row)
	}

	// A second run must refresh, not fail: the upsert targets (prefix, prefix_len).
	updated := "\ufeff" + `Registry,Assignment,Organization Name,Organization Address
MA-L,D8EB97,Renamed Vendor,New Address
`
	if err := os.WriteFile(csvPath, []byte(updated), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, imported, _, err = importFile(db, csvPath); err != nil || imported != 1 {
		t.Fatalf("re-import: imported=%d err=%v, want 1/nil", imported, err)
	}
	if err := db.Where("prefix = ? AND prefix_len = ?", "d8eb97", 24).First(&row).Error; err != nil {
		t.Fatal(err)
	}
	if row.Vendor != "Renamed Vendor" {
		t.Fatalf("vendor = %q, want the re-imported name", row.Vendor)
	}
}

func TestImportFileRejectsNonRegistryCSV(t *testing.T) {
	dir := t.TempDir()
	csvPath := filepath.Join(dir, "wrong.csv")
	if err := os.WriteFile(csvPath, []byte("mac,ip,hostname\naa:bb:cc:dd:ee:ff,10.0.0.1,nas\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	db, err := database.Open(filepath.Join(dir, "test.db"), gormlogger.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close(db) }()
	if err := database.Migrate(db); err != nil {
		t.Fatal(err)
	}

	if _, _, _, err := importFile(db, csvPath); err == nil {
		t.Fatal("a file without the IEEE header must be rejected wholesale, not row-skipped")
	}
}
