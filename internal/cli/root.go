package cli

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
)

var skipUpdateCheck bool

var rootCmd = &cobra.Command{
	Use:   "tresor",
	Short: "Encrypt and decrypt directory trees into a container file",
	Long:  "tresor is a CLI stub that will recursively encrypt and decrypt directory trees into a .tre container file.",
	PersistentPreRun: func(cmd *cobra.Command, args []string) {
		if skipUpdateCheck {
			return
		}
		checkForUpdate()
	},
}

func init() {
	rootCmd.PersistentFlags().BoolVar(&skipUpdateCheck, "skip-update-check", false, "Skip the GitHub update check at startup")
}

func Execute() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// ensureTreeExtension adds .tre extension if no extension is present
func ensureTreeExtension(filePath string) string {
	if filepath.Ext(filePath) == "" {
		return filePath + ".tre"
	}
	return filePath
}
