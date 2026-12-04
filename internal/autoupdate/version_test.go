package autoupdate

import "testing"

func TestVersionRejectsNonStableAndNonCanonicalForms(t *testing.T) {
	invalid := []string{
		"", "1.2.3", "v1.2", "v1.2.3.4", "v01.2.3", "v1.02.3", "v1.2.03",
		"v1.2.3-rc.1", "v1.2.3+build", "v1.2.3\n", "v1.2.-3", "v1.2.a", "V1.2.3",
	}
	for _, version := range invalid {
		t.Run(version, func(t *testing.T) {
			if _, err := CompareVersions(version, "v1.2.3"); err == nil {
				t.Fatalf("accepted %q as left operand", version)
			}
			if _, err := CompareVersions("v1.2.3", version); err == nil {
				t.Fatalf("accepted %q as right operand", version)
			}
		})
	}
}

func TestVersionComparesWithoutIntegerOverflow(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{a: "v1.2.3", b: "v1.2.3", want: 0},
		{a: "v1.2.4", b: "v1.2.3", want: 1},
		{a: "v1.2.3", b: "v1.2.4", want: -1},
		{a: "v2.0.0", b: "v10.0.0", want: -1},
		{a: "v999999999999999999999999999.0.0", b: "v1000000000000000000000000000.0.0", want: -1},
		{a: "v0.0.0", b: "v0.0.1", want: -1},
	}
	for _, test := range cases {
		got, err := CompareVersions(test.a, test.b)
		if err != nil || got != test.want {
			t.Errorf("CompareVersions(%q, %q) = %d, %v; want %d", test.a, test.b, got, err, test.want)
		}
	}
}
