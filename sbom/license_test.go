package sbom

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadmeLicenseFallback(t *testing.T) {
	dir := t.TempDir()
	readme := "Package notes.\n\nPermission is hereby granted, free of charge, to any person\n"
	if err := os.WriteFile(filepath.Join(dir, "Readme"), []byte(readme), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := ReadLicenseText(dir)
	if err != nil {
		t.Fatal(err)
	}
	if DetectLicense(got) != "MIT" {
		t.Fatalf("readme license: %q", DetectLicense(got))
	}
	plain := t.TempDir()
	if err := os.WriteFile(filepath.Join(plain, "Readme"), []byte("just a readme\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err = ReadLicenseText(plain)
	if err != nil {
		t.Fatal(err)
	}
	if got != "" {
		t.Fatalf("plain readme kept: %q", got)
	}
	withLicense := t.TempDir()
	if err := os.WriteFile(filepath.Join(withLicense, "Readme"), []byte(readme), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(withLicense, "LICENSE"), []byte("Apache License\nVersion 2.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err = ReadLicenseText(withLicense)
	if err != nil {
		t.Fatal(err)
	}
	if DetectLicense(got) != "Apache-2.0" {
		t.Fatalf("license file lost: %q", DetectLicense(got))
	}
}

func TestDetectLicense(t *testing.T) {
	cases := []struct {
		text string
		want string
	}{
		{"Apache License\nVersion 2.0, January 2004\n", "Apache-2.0"},
		{"Permission is hereby granted, free of charge, to any person\n", "MIT"},
		{"Apache License\nVersion 2.0\n\nPermission is hereby granted, free of charge\n", "Apache-2.0 OR MIT"},
		{"Redistribution and use in source and binary forms\nNeither the name of the authors\n", "BSD-3-Clause"},
		{"SQLite Is Public Domain\n", "LicenseRef-SQLite-PublicDomain"},
		{"This is free and unencumbered software released into the public domain.\n\nAnyone is free to copy, modify, publish, use, compile, sell, or\ndistribute this software\n", "Unlicense"},
		{"GNU GENERAL PUBLIC LICENSE\nVersion 2, June 1991\n", "GPL-2.0-only"},
		{"GNU GENERAL PUBLIC LICENSE\nVersion 2\nany later version\n", "GPL-2.0-or-later"},
		{"Mozilla Public License Version 2.0\nmeans either the GNU General Public License, Version 2.0, or any later versions of those licenses.\n", "MPL-2.0"},
		{"Mozilla Public License, version 2.0\nmeans either the GNU General Public License, Version 2.0, the GNU Lesser General Public License, Version 2.1, or any later versions of those licenses.\n", "MPL-2.0"},
		{"`SPDX-License-Identifier: BSD-3-Clause AND MPL-2.0`\nRedistribution and use in source and binary forms\nNeither the name\nMozilla Public License Version 2.0\nGNU General Public License\n", "BSD-3-Clause AND MPL-2.0"},
	}
	for _, tc := range cases {
		if got := DetectLicense(tc.text); got != tc.want {
			t.Errorf("detect(%q) = %s, want %s", tc.text, got, tc.want)
		}
	}
}

func TestFenceLicense(t *testing.T) {
	got := fenceLicense("## COPYING ##\n```\nMPL\n```\n")
	if !strings.HasPrefix(got, "````\n") || !strings.HasSuffix(got, "\n````\n") {
		t.Fatalf("fence: %q", got)
	}
	if !strings.Contains(got, "## COPYING ##") || !strings.Contains(got, "```\nMPL\n```") {
		t.Fatalf("body changed: %q", got)
	}
	plain := fenceLicense("Apache License\n")
	if !strings.HasPrefix(plain, "```\n") || !strings.HasSuffix(plain, "\n```\n") {
		t.Fatalf("plain fence: %q", plain)
	}
}

func TestCleanExpression(t *testing.T) {
	cases := map[string]string{
		"MIT":                            "MIT",
		"(MIT OR Apache-2.0)":            "MIT OR Apache-2.0",
		"Apache-2.0 WITH LLVM-exception": "Apache-2.0 WITH LLVM-exception",
		"UNLICENSED":                     "",
		"SEE LICENSE IN LICENSE":         "",
		"":                               "",
	}
	for in, want := range cases {
		if got := CleanExpression(in); got != want {
			t.Errorf("CleanExpression(%q) = %q, want %q", in, got, want)
		}
	}
}
