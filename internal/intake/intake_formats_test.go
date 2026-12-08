package intake

import (
	"bytes"
	"compress/gzip"
	"testing"
)

func TestParseClamAVAndGzip(t *testing.T) {
	raw := "# comment\n" +
		md5A + ":4096:Win.Malware.Demo\n" +
		sha256A + ":*:Linux.Backdoor.Demo:73\n" +
		"not-a-valid-line\n"

	iocs, err := Parse(FormatClamAV, []byte(raw))
	if err != nil {
		t.Fatalf("Parse(clamav): %v", err)
	}
	if len(iocs) != 2 {
		t.Fatalf("got %d IOCs, want 2: %+v", len(iocs), iocs)
	}
	if got := hasHash(iocs, md5A); got == nil || got.HashType != "MD5" || got.ThreatName != "Win.Malware.Demo" {
		t.Errorf("md5 IOC wrong: %+v", got)
	}
	if got := hasHash(iocs, sha256A); got == nil || got.HashType != "SHA256" || got.ThreatName != "Linux.Backdoor.Demo" {
		t.Errorf("sha256 IOC wrong: %+v", got)
	}

	// Verify transparent gzip decompression.
	var gzBuf bytes.Buffer
	zw := gzip.NewWriter(&gzBuf)
	if _, err := zw.Write([]byte(raw)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	gzIOCs, err := Parse(FormatClamAV, gzBuf.Bytes())
	if err != nil {
		t.Fatalf("Parse(clamav gzip): %v", err)
	}
	if len(gzIOCs) != 2 {
		t.Fatalf("gzip got %d IOCs, want 2", len(gzIOCs))
	}
}

func TestParseHashList(t *testing.T) {
	raw := "# MalwareBazaar full_sha256.txt style\n" +
		sha256A + "\n" +
		sha256B + ",LockBit\n" +
		sha1A + "\tMirai.Bot\n" +
		md5A + " Emotet Dropper\n" +
		"invalidhash\n"

	iocs, err := Parse(FormatHashList, []byte(raw))
	if err != nil {
		t.Fatalf("Parse(hashlist): %v", err)
	}
	if len(iocs) != 4 {
		t.Fatalf("got %d IOCs, want 4: %+v", len(iocs), iocs)
	}
	if got := hasHash(iocs, sha256A); got == nil || got.ThreatName != "HashList" {
		t.Errorf("plain sha256 wrong: %+v", got)
	}
	if got := hasHash(iocs, sha256B); got == nil || got.ThreatName != "LockBit" {
		t.Errorf("csv sha256 wrong: %+v", got)
	}
	if got := hasHash(iocs, sha1A); got == nil || got.ThreatName != "Mirai.Bot" {
		t.Errorf("tab sha1 wrong: %+v", got)
	}
	if got := hasHash(iocs, md5A); got == nil || got.ThreatName != "Emotet Dropper" {
		t.Errorf("space md5 wrong: %+v", got)
	}
}
