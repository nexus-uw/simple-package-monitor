// Command spm-server will serve ingest and the HTML UI in a later milestone.
// The stub does not listen and does not open a database.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "spm-server: not implemented")
	fmt.Fprintln(os.Stderr, "Ingest, enrollment, and the HTML UI are later milestones. This process does not listen.")
	os.Exit(1)
}
