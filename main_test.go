package main

import (
	"flag"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestLocalOverridesSetting runs main in a child process, since it parses the
// real command line. With -h it exits right after the flags are parsed: 0 if
// all of them are known, 2 if not.
func TestLocalOverridesSetting(t *testing.T) {
	if args := os.Getenv("GERBIL_TEST_ARGS"); args != "" {
		os.Args = append([]string{"gerbil"}, strings.Fields(args)...)
		flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ExitOnError)
		main()
		return
	}

	run := func(t *testing.T, env, args string) string {
		t.Helper()
		cmd := exec.Command(os.Args[0], "-test.run=^TestLocalOverridesSetting$")
		cmd.Env = append(os.Environ(), "GERBIL_TEST_ARGS="+args, "LOCAL_OVERRIDES="+env)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("LOCAL_OVERRIDES=%q gerbil %s: %v\n%s", env, args, err, out)
		}
		return string(out)
	}

	t.Run("flag", func(t *testing.T) {
		run(t, "", "--local-overrides=a.example.com,b.example.com -h")
	})

	// Registering the flag sets the variable to the flag's default, which
	// would drop the value from the environment.
	t.Run("environment variable", func(t *testing.T) {
		if usage := run(t, "a.example.com", "-h"); strings.Contains(usage, "-local-overrides") {
			t.Errorf("--local-overrides is registered although LOCAL_OVERRIDES is set, which empties it")
		}
	})
}
