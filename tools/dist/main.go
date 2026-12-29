// Command dist builds the packages for Windows, macOS and Linux in dist/.
// Run it from the top folder: go run ./tools/dist [windows-amd64 ...]
package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

var platforms = []string{"windows-amd64", "darwin-arm64", "darwin-amd64", "linux-amd64", "linux-arm64"}

func main() {
	want := os.Args[1:]
	if len(want) == 0 {
		want = platforms
	}
	for _, p := range want {
		if !slices.Contains(platforms, p) {
			fail(fmt.Errorf("unknown platform %q; use %s", p, strings.Join(platforms, ", ")))
		}
	}
	sums := ""
	for _, p := range want {
		out, err := build(p)
		if err != nil {
			fail(fmt.Errorf("%s: %w", p, err))
		}
		b, err := os.ReadFile(out)
		if err != nil {
			fail(err)
		}
		sums += fmt.Sprintf("%x  %s\n", sha256.Sum256(b), filepath.Base(out))
		fmt.Println(out)
	}
	// In the form that sha256sum --check reads.
	if err := os.WriteFile(filepath.Join("dist", "SHA256SUMS"), []byte(sums), 0o644); err != nil {
		fail(err)
	}
	fmt.Println(filepath.Join("dist", "SHA256SUMS"))
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "dist:", err)
	os.Exit(1)
}

func build(platform string) (string, error) {
	goos, arch, _ := strings.Cut(platform, "-")
	tmp, err := os.MkdirTemp("", "wtm-dist-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	exe, ext := "wtm", ".tar.gz"
	if goos == "windows" {
		exe, ext = "wtm.exe", ".zip"
	}
	bin := filepath.Join(tmp, exe)
	c := exec.Command("go", "build", "-trimpath", "-ldflags", "-s -w", "-o", bin, ".")
	c.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+goos, "GOARCH="+arch)
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	if err := c.Run(); err != nil {
		return "", err
	}
	files := []string{bin, "README.md", "SECURITY.md", "THIRD-PARTY.md", "LICENSE"}
	if goos == "linux" {
		files = append(files, "wtm.service")
	}
	if err := os.MkdirAll("dist", 0o755); err != nil {
		return "", err
	}
	name := "wtm-" + platform
	out := filepath.Join("dist", name+ext)
	f, err := os.Create(out)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if goos == "windows" {
		err = writeZip(f, name, files)
	} else {
		err = writeTar(f, name, files)
	}
	if err != nil {
		return "", err
	}
	return out, f.Close()
}

// mode is set here because Windows files have no executable permission.
func mode(path string) os.FileMode {
	if strings.HasPrefix(filepath.Base(path), "wtm") && filepath.Ext(path) != ".service" {
		return 0o755
	}
	return 0o644
}

func writeTar(w io.Writer, dir string, files []string) error {
	z := gzip.NewWriter(w)
	t := tar.NewWriter(z)
	now := time.Now().Truncate(time.Second)
	for _, p := range files {
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		h := &tar.Header{Name: dir + "/" + filepath.Base(p), Mode: int64(mode(p)), Size: int64(len(b)), ModTime: now, Typeflag: tar.TypeReg}
		if err := t.WriteHeader(h); err != nil {
			return err
		}
		if _, err := t.Write(b); err != nil {
			return err
		}
	}
	if err := t.Close(); err != nil {
		return err
	}
	return z.Close()
}

func writeZip(w io.Writer, dir string, files []string) error {
	z := zip.NewWriter(w)
	now := time.Now()
	for _, p := range files {
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		h := &zip.FileHeader{Name: dir + "/" + filepath.Base(p), Method: zip.Deflate, Modified: now}
		h.SetMode(mode(p))
		f, err := z.CreateHeader(h)
		if err != nil {
			return err
		}
		if _, err := f.Write(b); err != nil {
			return err
		}
	}
	return z.Close()
}
