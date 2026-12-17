package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/s-b-repo/cau/internal/posture"
	"github.com/s-b-repo/cau/internal/report"
)

func cmdPosture(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("posture", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, `Usage: cau posture [flags]

Read the application firewall and FileVault on macOS, Windows Firewall and
BitLocker on Windows, or the nftables input policy and the root volume's
dm-crypt layers on Linux. Reading the nftables ruleset needs root; without it
the firewall is reported unavailable. This command reports settings without
modifying them.

Flags:
  --format <fmt>   text or json (default text)

Exit codes: 0 settings observed, 2 incomplete or unsupported, 3 output error,
4 usage.
`)
	}
	format := fs.String("format", "text", "output format: text or json")
	if err := fs.Parse(interspersed(fs, args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return report.ExitOK
		}
		return report.ExitUsage
	}
	if fs.NArg() != 0 || (*format != "text" && *format != "json") {
		fs.Usage()
		return report.ExitUsage
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM) // audit:ok standalone CLI context cancelled by signals
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	settings := posture.Read(ctx)
	var err error
	if *format == "json" {
		err = writeJSON(stdout, settings)
	} else {
		var output strings.Builder
		fmt.Fprintf(&output, "Firewall %s (%s)\n", settings.Firewall.Status, settings.Firewall.Source)
		for _, profile := range settings.Firewall.Profiles {
			fmt.Fprintf(&output, "  %s enabled=%t\n", profile.Name, profile.Enabled)
		}
		disk := settings.DiskEncryption
		fmt.Fprintf(&output, "Disk encryption %s (%s)\n  protection=%s volume=%s\n",
			disk.Status, disk.Source, disk.Protection, disk.Volume)
		if settings.MAC != nil {
			fmt.Fprintf(&output, "MAC selinux=%s apparmor=%s", settings.MAC.SELinux, settings.MAC.AppArmor)
			if len(settings.MAC.LSMs) > 0 {
				fmt.Fprintf(&output, " lsms=%s", strings.Join(settings.MAC.LSMs, ","))
			}
			output.WriteByte('\n')
		}
		if kh := settings.KernelHardening; kh != nil {
			fmt.Fprintf(&output, "Kernel hardening lockdown=%s secure_boot=%s\n", kh.Lockdown, kh.SecureBoot)
			if len(kh.WeakenedSysctls) > 0 {
				fmt.Fprintf(&output, "  weakened_sysctls=%s\n", strings.Join(kh.WeakenedSysctls, ", "))
			}
		}
		_, err = io.WriteString(stdout, output.String())
	}
	if err != nil {
		return fail(stderr, report.ExitRunFailed, "write security posture: %v", err)
	}
	if !settings.Complete() {
		return report.ExitScanFailed
	}
	return report.ExitOK
}
