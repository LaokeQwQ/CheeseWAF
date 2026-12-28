package ip

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LaokeQwQ/CheeseWAF/internal/config"
)

func TestGeoIPPolicyCountryCIDRLookup(t *testing.T) {
	policy, err := NewGeoIPPolicy(config.GeoIPConfig{
		Enabled:          true,
		BlockedCountries: []string{"us"},
		CountryCIDRs: map[string][]string{
			"us": {"203.0.113.0/24"},
		},
	})
	if err != nil {
		t.Fatalf("NewGeoIPPolicy returned error: %v", err)
	}

	if country := policy.Country("203.0.113.7"); country != "US" {
		t.Fatalf("Country() = %q, want US", country)
	}
	if !policy.Blocked("203.0.113.7") {
		t.Fatal("Blocked() = false, want true")
	}
	if policy.Blocked("198.51.100.1") {
		t.Fatal("Blocked() = true for an unmapped IP, want false")
	}

	location := policy.Lookup("203.0.113.7")
	if location.CountryCode != "US" {
		t.Fatalf("Lookup().CountryCode = %q, want US", location.CountryCode)
	}
	if location.Source != "cidr" {
		t.Fatalf("Lookup().Source = %q, want cidr", location.Source)
	}
	metadata := location.Metadata()
	if metadata["country_code"] != "US" {
		t.Fatalf("metadata country_code = %#v, want US", metadata["country_code"])
	}
	if metadata["source"] != "cidr" {
		t.Fatalf("metadata source = %#v, want cidr", metadata["source"])
	}
}

func TestGeoIPPolicyRejectsInvalidCIDR(t *testing.T) {
	_, err := NewGeoIPPolicy(config.GeoIPConfig{
		CountryCIDRs: map[string][]string{
			"US": {"not-a-cidr"},
		},
	})
	if err == nil {
		t.Fatal("NewGeoIPPolicy returned nil error for invalid CIDR")
	}
}

func TestGeoIPPolicyIgnoresMissingDatabase(t *testing.T) {
	policy, err := NewGeoIPPolicy(config.GeoIPConfig{
		Database: filepath.Join(t.TempDir(), "missing.mmdb"),
	})
	if err != nil {
		t.Fatalf("NewGeoIPPolicy returned error for missing optional database: %v", err)
	}
	if country := policy.Country("203.0.113.7"); country != "" {
		t.Fatalf("Country() = %q without CIDR/mmdb data, want empty", country)
	}
}

func TestGeoIPPolicyRejectsInvalidDatabase(t *testing.T) {
	database := filepath.Join(t.TempDir(), "bad.mmdb")
	if err := os.WriteFile(database, []byte("not an mmdb"), 0o600); err != nil {
		t.Fatalf("WriteFile returned error: %v", err)
	}

	_, err := NewGeoIPPolicy(config.GeoIPConfig{Database: database})
	if err == nil {
		t.Fatal("NewGeoIPPolicy returned nil error for invalid database")
	}
}

func TestGeoIPLocationMetadataIncludesPrecisionFields(t *testing.T) {
	location := GeoIPLocation{
		CountryCode:  "CN",
		CountryName:  "中国",
		Continent:    "AS",
		City:         "杭州",
		Region:       "浙江",
		RegionCode:   "ZJ",
		District:     "西湖区",
		DistrictCode: "XH",
		Street:       "文三路",
		StreetCode:   "WSL",
		Latitude:     30.259,
		Longitude:    120.13,
		Accuracy:     12,
		Source:       "mmdb",
	}

	metadata := location.Metadata()
	for key, want := range map[string]any{
		"country_code":    "CN",
		"city":            "杭州",
		"region":          "浙江",
		"district":        "西湖区",
		"district_code":   "XH",
		"street":          "文三路",
		"street_code":     "WSL",
		"lat":             30.259,
		"lon":             120.13,
		"accuracy_radius": uint16(12),
		"source":          "mmdb",
	} {
		if got := metadata[key]; got != want {
			t.Fatalf("metadata[%s] = %#v, want %#v", key, got, want)
		}
	}
}

func TestGeoIPPolicyPrecisionDatabaseAddsStreetLevelLocation(t *testing.T) {
	database := filepath.Join(t.TempDir(), "precision.json")
	raw := []byte(`{
  "records": [
    {
      "cidr": "203.0.113.0/24",
      "country_code": "CN",
      "country_name": "中国",
      "continent": "AS",
      "region": "浙江",
      "region_code": "ZJ",
      "city": "杭州",
      "district": "西湖区",
      "street": "文三路",
      "lat": 30.259,
      "lon": 120.13,
      "accuracy_radius": 2,
      "source": "local-precision"
    },
    {
      "cidr": "203.0.113.7/32",
      "city": "杭州",
      "district": "西湖区",
      "street": "学院路",
      "lat": 30.267,
      "lon": 120.122,
      "accuracy_radius": 1,
      "source": "local-precision-host"
    }
  ]
}`)
	if err := os.WriteFile(database, raw, 0o600); err != nil {
		t.Fatalf("write precision database: %v", err)
	}
	policy, err := NewGeoIPPolicy(config.GeoIPConfig{PrecisionDatabase: database})
	if err != nil {
		t.Fatalf("NewGeoIPPolicy returned error: %v", err)
	}
	location := policy.Lookup("203.0.113.7")
	if location.CountryCode != "CN" || location.City != "杭州" || location.District != "西湖区" || location.Street != "学院路" {
		t.Fatalf("unexpected precision location: %+v", location)
	}
	if location.Accuracy != 1 || location.Source != "local-precision-host" {
		t.Fatalf("unexpected precision metadata: %+v", location)
	}
}

// A one-node IPv4 MMDB: 0.0.0.0/1 is empty (pointer 1), 128.0.0.0/1
// points to the first record after the 16-byte separator (pointer 17).
func writeGeoIPTestMMDB(t *testing.T) string {
	t.Helper()
	// Short UTF-8 strings use 0x40 + length, maps use 0xe0 + entry count.
	str := func(s string) string { return string(rune(0x40+len(s))) + s }
	db := "\x00\x00\x01\x00\x00\x11" + strings.Repeat("\x00", 16) +
		"\xe2" + str("country") + "\xe1" + str("iso_code") + str("US") +
		str("location") + "\xe1" + str("accuracy_radius") + "\xa2\x01\x2c" +
		"\xab\xcd\xefMaxMind.com\xe9" +
		str("node_count") + "\xc1\x01" + str("record_size") + "\xa1\x18" +
		str("ip_version") + "\xa1\x04" + str("database_type") + str("Test") +
		str("binary_format_major_version") + "\xa1\x02" + str("binary_format_minor_version") + "\xa0" +
		str("build_epoch") + "\x01\x02\x01" + str("languages") + "\x01\x04" + str("en") +
		str("description") + "\xe1" + str("en") + str("Test")
	path := filepath.Join(t.TempDir(), "country.mmdb")
	if err := os.WriteFile(path, []byte(db), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestGeoIPPolicyMMDBLookup(t *testing.T) {
	path := writeGeoIPTestMMDB(t)
	precision := filepath.Join(t.TempDir(), "precision.json")
	for _, optional := range []string{"", precision} {
		policy, err := NewGeoIPPolicy(config.GeoIPConfig{Database: path, PrecisionDatabase: optional})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = policy.Close() })
		want := GeoIPLocation{CountryCode: "US", Source: "mmdb", Accuracy: 300}
		for _, addr := range []string{"203.0.113.7", "::ffff:203.0.113.7"} {
			if got := policy.Lookup(addr); got != want {
				t.Errorf("Lookup(%q) with precision %q = %+v, want %+v", addr, optional, got, want)
			}
		}
		if got := policy.Lookup("10.0.0.1").Metadata(); got != nil {
			t.Errorf("unexpected metadata on MMDB miss: %+v", got)
		}
	}
}

func TestGeoIPPolicyMMDBWithLocalOverrides(t *testing.T) {
	precision := filepath.Join(t.TempDir(), "precision.json")
	data := `[{"ip":"203.0.113.7","accuracy_radius":2},{"ip":"2001:db8::1","city":"Example"}]`
	if err := os.WriteFile(precision, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	policy, err := NewGeoIPPolicy(config.GeoIPConfig{
		Database:          writeGeoIPTestMMDB(t),
		PrecisionDatabase: precision,
		CountryCIDRs:      map[string][]string{"CA": {"10.0.0.0/24", "198.51.100.0/24", "2001:db8::/32"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = policy.Close() })
	for addr, want := range map[string]GeoIPLocation{
		"::ffff:203.0.113.7": {CountryCode: "US", Accuracy: 2, Source: "precision-json"},
		"198.51.100.7":       {CountryCode: "CA", Accuracy: 300, Source: "cidr"},
		"10.0.0.1":           {CountryCode: "CA", Source: "cidr"},
		"2001:db8::1":        {CountryCode: "CA", City: "Example", Source: "precision-json"},
	} {
		if got := policy.Lookup(addr); got != want {
			t.Errorf("Lookup(%q) = %+v, want %+v", addr, got, want)
		}
	}
}
