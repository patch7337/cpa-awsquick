package tests

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unsafe"
)

func TestPluginstorePackageAndChecksum(t *testing.T) {
	outDir := t.TempDir()
	var (
		cmd         *exec.Cmd
		zipName     string
		expectedBin string
		scriptLabel string
	)
	if runtime.GOOS == "windows" {
		scriptPath, err := filepath.Abs(filepath.Join("..", "scripts", "package-release.ps1"))
		if err != nil {
			t.Fatalf("abs script path: %v", err)
		}
		scriptLabel = "package-release.ps1"
		psExe := "pwsh"
		if _, err := exec.LookPath(psExe); err != nil {
			psExe = "powershell"
		}
		cmd = exec.Command(psExe, "-NoProfile", "-File", scriptPath, "-Version", "0.9.9", "-OutputDir", outDir)
		zipName = "cpa-awsquick_0.9.9_windows_amd64.zip"
		expectedBin = "cpa-awsquick.dll"
	} else {
		scriptPath, err := filepath.Abs(filepath.Join("..", "scripts", "package-release.sh"))
		if err != nil {
			t.Fatalf("abs script path: %v", err)
		}
		scriptLabel = "package-release.sh"
		cmd = exec.Command("bash", scriptPath, "--version", "0.9.9", "--output-dir", outDir)
		zipName = fmt.Sprintf("cpa-awsquick_0.9.9_%s_%s.zip", runtime.GOOS, runtime.GOARCH)
		expectedBin = "cpa-awsquick" + sharedLibExt
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s failed: %v\n%s", scriptLabel, err, string(out))
	}

	zipPath := filepath.Join(outDir, zipName)
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		t.Fatalf("open zip %s: %v", zipPath, err)
	}
	defer zr.Close()

	if len(zr.File) != 1 {
		t.Fatalf("expected flat single-entry zip, got %d entries", len(zr.File))
	}
	entryName := zr.File[0].Name
	if strings.ContainsAny(entryName, `/\`) || entryName != expectedBin {
		t.Fatalf("pluginstore requires flat root binary %s, got %q", expectedBin, entryName)
	}

	zipBytes, err := os.ReadFile(zipPath)
	if err != nil {
		t.Fatalf("read zip: %v", err)
	}
	sum := sha256.Sum256(zipBytes)
	wantHash := hex.EncodeToString(sum[:])

	checksumRaw, err := os.ReadFile(filepath.Join(outDir, "checksums.txt"))
	if err != nil {
		t.Fatalf("read checksums.txt: %v", err)
	}
	wantLine := wantHash + "  " + zipName
	if strings.TrimSpace(string(checksumRaw)) != wantLine {
		t.Fatalf("checksum mismatch:\ngot:  %q\nwant: %q", strings.TrimSpace(string(checksumRaw)), wantLine)
	}

	// The shipped archive is what end users dlopen: prove the packaged binary itself (not a
	// fresh ad-hoc build) exports the C-ABI, initialises against a host API, reports the version
	// stamped in by the release script, and is installed with sane on-disk permissions.
	binInfo, err := os.Stat(filepath.Join(outDir, expectedBin))
	if err != nil {
		t.Fatalf("stat packaged binary: %v", err)
	}
	if runtime.GOOS != "windows" {
		// A c-shared library is dlopen'ed (never exec'ed), so Go emits it without the x bit;
		// the security-relevant property is that it is not writable by group/others.
		if binInfo.Mode().Perm()&0o022 != 0 {
			t.Fatalf("packaged binary must not be group/world-writable, got mode %v", binInfo.Mode().Perm())
		}
	}
	// Load the packaged binary via the same C-ABI path loadRealDLL uses, but pointing at the
	// release artifact instead of a fresh ad-hoc build. On Windows the DLL stays mapped until
	// process exit, so load a copy outside outDir to keep the TempDir cleanup working.
	loadPath := filepath.Join(outDir, expectedBin)
	if runtime.GOOS == "windows" {
		src, err := os.Open(loadPath)
		if err != nil {
			t.Fatalf("open packaged dll: %v", err)
		}
		defer src.Close()
		loadPath = filepath.Join(os.TempDir(), "cpa-awsquick-pkg-"+expectedBin)
		dst, err := os.Create(loadPath)
		if err != nil {
			t.Fatalf("create dll copy: %v", err)
		}
		defer os.Remove(loadPath)
		if _, err := src.WriteTo(dst); err != nil {
			dst.Close()
			t.Fatalf("copy dll: %v", err)
		}
		dst.Close()
	}
	lib, err := openNativePlugin(loadPath)
	if err != nil {
		t.Fatalf("load packaged binary: %v", err)
	}
	h := newHostHarness()
	setActiveHarness(h)
	lp := &loadedPlugin{
		lib:     lib,
		api:     newCABIPluginAPI(),
		hostAPI: newCABIHostAPI(),
		harness: h,
	}
	if rc := lib.init(unsafe.Pointer(lp.hostAPI), unsafe.Pointer(lp.api)); rc != 0 {
		lib.shutdown()
		t.Fatalf("packaged plugin init failed rc=%d", rc)
	}
	defer lp.close()
	if uint32(lp.api.abi_version) != 1 {
		t.Fatalf("packaged plugin abiVersion=%d, want 1", uint32(lp.api.abi_version))
	}
	ok, regRaw, errObj, rc := lp.call(t, "plugin.register", map[string]any{
		"config_yaml":    []byte("enabled: true\n"),
		"schema_version": 10,
	})
	if !ok || rc != 0 {
		t.Fatalf("packaged plugin.register failed rc=%d err=%+v", rc, errObj)
	}
	var reg struct {
		Metadata struct {
			Name    string `json:"Name"`
			Version string `json:"Version"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(regRaw, &reg); err != nil {
		t.Fatalf("decode packaged registration: %v", err)
	}
	// The release script injects --version via -ldflags; a stale/missing stamp ships the wrong
	// version to the pluginstore, so the packaged binary must report exactly the requested one.
	if reg.Metadata.Name == "" || reg.Metadata.Version != "0.9.9" {
		t.Fatalf("packaged plugin must report name and version 0.9.9, got name=%q version=%q", reg.Metadata.Name, reg.Metadata.Version)
	}
}
