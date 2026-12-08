//go:build android

package hwanchor

import (
	"context"
	"strings"
	"time"

	"github.com/s-b-repo/cau/internal/nativecmd"
)

func captureNative(opts Options) (*Snapshot, bool, error) {
	var snap *Snapshot
	if s, err := openSysfs(DefaultSysfs); err == nil {
		snap = newEmptySnapshot(DefaultSysfs, opts.Now)
		s.dmi(snap)
		s.net(snap)
		s.tpm(snap)
		s.rng(snap)
	} else {
		snap = newEmptySnapshot("android-properties", opts.Now)
		for _, name := range DMIFields {
			snap.DMI[name] = Field{State: StateAbsent, Reason: "sysfs unavailable"}
		}
		snap.TPM = TPM{State: StateAbsent, Reason: "Android uses StrongBox/KeyMint rather than sysfs TPM", VersionMajor: Field{State: StateAbsent}, PCRBank: "sha256", PCRs: []PCR{}, Quote: Quote{Status: QuoteNotCaptured, Reason: "no discrete sysfs TPM"}}
		snap.Unverifiable = append(snap.Unverifiable, Unverifiable{Anchor: "tpm.quote", State: StateNotCaptured, Reason: snap.TPM.Quote.Reason})
		snap.RNG = RNG{State: StateAbsent, Current: "none", Available: []string{}, Reason: "sysfs hw_random unavailable"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second) // audit:ok bounded Android getprop query
	defer cancel()
	props := map[string]string{}
	for _, key := range []string{
		"ro.product.manufacturer", "ro.product.brand", "ro.product.model", "ro.product.device",
		"ro.serialno", "ro.boot.serialno", "ro.product.board", "ro.hardware",
		"ro.bootloader", "ro.build.display.id", "ro.build.date",
	} {
		if out, warned, err := nativecmd.Unix(ctx, "/system/bin/getprop", key); err == nil && !warned {
			if v := strings.TrimSpace(string(out)); v != "" {
				props[key] = v
			}
		}
	}
	overlayAndroidHardware(snap, props)
	return snap, true, nil
}
