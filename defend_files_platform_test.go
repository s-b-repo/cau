package main

import "testing"

func TestSameOrUnderPathCrossPlatform(t *testing.T) {
	if !sameOrUnderPath(`c:\programdata\cau\quarantine\blobs\aa`, `C:\ProgramData\CAU\quarantine`, "windows") {
		t.Fatal("expected Windows case-insensitive vault match")
	}
	if !sameOrUnderPath(`C:/ProgramData/CAU/quarantine`, `C:\ProgramData\CAU\quarantine`, "windows") {
		t.Fatal("expected Windows slash-normalized exact match")
	}
	if sameOrUnderPath(`C:\ProgramData\CAU\quarantine2\x`, `C:\ProgramData\CAU\quarantine`, "windows") {
		t.Fatal("prefix collision should not match")
	}
	if !sameOrUnderPath(`/Users/Alice/Downloads/x`, `/users/alice/downloads`, "darwin") {
		t.Fatal("expected Darwin case-insensitive match")
	}
	if sameOrUnderPath(`/var/lib/CAU/x`, `/var/lib/cau`, "linux") {
		t.Fatal("Linux path comparison must remain case-sensitive")
	}
}
