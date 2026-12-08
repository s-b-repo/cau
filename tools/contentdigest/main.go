// Command contentdigest prints the digest of this tree's detection content,
// the value the release build pins into the agent. `make build` runs it so a
// binary knows what content it shipped with; the agent recomputes the same
// digest over what it finds on disk and reports the difference as
// defend.weak.content-drift — a stale install is a silent coverage loss, and
// this is what makes it loud.
//
// Usage: go run ./tools/contentdigest [rules-dir] [hashes.txt] [fuzzy.txt]
package main

import (
	"fmt"
	"os"

	"github.com/s-b-repo/cau/internal/resources"
)

func main() {
	files := []string{}
	for _, p := range os.Args[1:] {
		if p == "" {
			continue
		}
		if rules, err := resources.RuleFiles(p); err == nil {
			files = append(files, rules...)
			continue
		}
		if _, err := os.Stat(p); err == nil {
			files = append(files, p)
		}
	}
	if len(files) == 0 {
		return // no content: the daemon skips the check, as does this tool
	}
	digest, err := resources.ContentDigest(files)
	if err != nil {
		fmt.Fprintln(os.Stderr, "contentdigest:", err)
		os.Exit(1)
	}
	fmt.Println(digest)
}
