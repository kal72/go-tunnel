//go:build darwin

package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestBuildDarwinHelperScript(t *testing.T) {
	t.Parallel()

	script := buildDarwinHelperScript(
		`/Applications/GoTunnel's "App".app/Contents/MacOS/GoTunnel`,
		`/tmp/gotunnel-tun-123/config.json`,
		`/tmp/gotunnel-tun-123/helper.log`,
	)

	assert.Contains(t, script, "do shell script ")
	assert.Contains(t, script, "with administrator privileges")
	assert.NotContains(t, script, "nohup")
	assert.NotContains(t, script, "/dev/null 2>&1 &")
	assert.Contains(t, script, "</dev/null >>")
	assert.Contains(t, script, "2>&1")
	// shQuote escapes ' as '\'' and appleScriptQuote escapes \ as \\ and " as \".
	assert.Contains(t, script, `GoTunnel'\\''s \"App\".app`)
}
