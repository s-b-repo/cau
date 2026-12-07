package tradecraft

// This file extends the behavioural pass with four implant families the
// catalogue had no class for. Each is split the way the catalog scores it: a
// behaviour with no ordinary use convicts a file by itself, and a behaviour an
// administrator's script also produces corroborates and waits for a second
// signal. The lookalikes are the reason for the split, and each is pinned in
// implant_vectors_test.go.
//
//   - classMinerPool convicts: a mining pool URL has no reason to appear in
//     anything that is not a miner.
//   - classMinerBinary corroborates: anti-miner tooling names xmrig to kill
//     it, and a blocklist is not an implant.
//   - classIMDS, classSSHImplant, classBrowserCreds corroborate: cloud
//     applications read their own role credentials, deploy tooling installs
//     keys, and password managers read browser stores. The shape in a dropped
//     script is what makes them evidence, and the score says so.

func init() {
	vectors = append(vectors, implantVectors...)
}

var implantVectors = []vector{
	v(classMinerPool, "stratum", `stratum\+(?:tcp|ssl)://`),

	v(classMinerBinary, "xmrig", `\b(?:xmrig|xmr-stak)\b`),
	v(classMinerBinary, "miner", `\b(?:cpuminer|ethminer|phoenixminer|nbminer|minerd)\b`),
	v(classMinerBinary, "cryptonight", `\bcryptonight\b|\brandomx\b`),

	v(classIMDS, "169.254.169.254", `169\.254\.169\.254\b`,
		`(?:latest/meta-data|iam/security-credentials|metadata/identity|computeMetadata/v\d)`).within(sameUnit),
	v(classIMDS, "metadata.google.internal", `metadata\.google\.internal\b`,
		`computeMetadata/v1(?:/instance)?/service-accounts`).within(sameUnit),

	v(classSSHImplant, "authorized_keys", `authorized_keys`,
		`(?:>>|>\s|tee\b|Add-Content|Set-Content|Write-Output|echo\b)`).within(nearby),

	v(classBrowserCreds, "login data", `\bLogin Data\b`, `(?:\bChrome\b|User Data\b|\bEdge\b)`).within(sameUnit),
	v(classBrowserCreds, "key4.db", `\bkey4\.db\b`, `(?:\bmozilla\b|\bFirefox\b)`).within(sameUnit),
	v(classBrowserCreds, "cookies.sqlite", `\bcookies\.sqlite\b`, `(?:\bmozilla\b|\bFirefox\b)`).within(sameUnit),
	v(classBrowserCreds, "logins.json", `\blogins\.json\b`, `(?:\bmozilla\b|\bFirefox\b)`).within(sameUnit),
}
