package patches

import (
	"strings"
	"time"
)

const androidPatchStaleAfter = 90 * 24 * time.Hour

type androidPatchProps struct {
	release       string
	buildID       string
	securityPatch string
}

func readAndroidPatch(result *Assessment, props androidPatchProps, now time.Time) {
	result.OS.ID = "android"
	result.Source = "android-security-patch-level"
	result.Restart = Restart{State: Unknown, Source: "android-ota", Reason: "Android pending OTA restart state is not exposed through getprop"}

	if v := strings.TrimSpace(props.release); v != "" && nativeToken.MatchString(v) {
		result.OS.Version = v
	}
	if b := strings.TrimSpace(props.buildID); b != "" && nativeToken.MatchString(b) {
		result.OS.Build = b
	}

	patchDate := strings.TrimSpace(props.securityPatch)
	if patchDate == "" {
		result.AssessmentStatus = Unknown
		result.Metadata.Status = Unknown
		result.Warnings = append(result.Warnings, "ro.build.version.security_patch could not be read")
		return
	}
	parsed, err := time.Parse("2006-01-02", patchDate)
	if err != nil {
		result.AssessmentStatus = Unknown
		result.Metadata.Status = Unknown
		result.Warnings = append(result.Warnings, "ro.build.version.security_patch has an unexpected format")
		return
	}
	assessedAt := now.UTC()
	result.AssessedAt = &assessedAt
	parsedUTC := parsed.UTC()
	result.Metadata.LastSuccessfulSearchAt = &parsedUTC

	if now.UTC().Sub(parsedUTC) > androidPatchStaleAfter {
		result.Metadata.Status = Stale
		result.AssessmentStatus = Partial
		result.Updates = append(result.Updates, Update{
			ID:               "android-security-patch-level",
			InstalledVersion: patchDate,
			CandidateVersion: "newer-than-" + patchDate,
			RequiresRestart:  true,
		})
		result.Warnings = append(result.Warnings, "Android security patch level is older than 90 days")
		return
	}
	result.Metadata.Status = Current
	result.AssessmentStatus = Complete
}
