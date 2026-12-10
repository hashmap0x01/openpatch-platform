package report

import (
	"archive/zip"
	"bytes"
	"io"
	"strings"
	"testing"
	"time"
)

func TestCSVNeutralisesFormulae(t *testing.T) {
	var buffer bytes.Buffer
	err := CSV(&buffer, []string{"name", "value"}, [][]string{
		{"=HYPERLINK(\"http://example\")", "plain"},
		{"-1", "with,comma"},
	})
	if err != nil {
		t.Fatal(err)
	}
	body := buffer.String()
	if strings.Contains(body, "\n=HYPERLINK") {
		t.Fatalf("formula was not neutralised:\n%s", body)
	}
	if !strings.Contains(body, "\"'=HYPERLINK") {
		t.Fatalf("expected a leading quote:\n%s", body)
	}
	if !strings.Contains(body, "\"with,comma\"") {
		t.Fatalf("comma field was not quoted:\n%s", body)
	}
}

func TestBuildGPO(t *testing.T) {
	body, err := BuildGPO(GPOOptions{
		ServerURL:       "https://patch.internal.lan/",
		EnrollmentToken: "op_enroll_test",
		RootCAPEM:       "-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----\n",
		Ring:            "pilot",
		Now:             time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	reader, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, file := range reader.File {
		handle, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		content, err := io.ReadAll(handle)
		handle.Close()
		if err != nil {
			t.Fatal(err)
		}
		files[file.Name] = string(content)
	}
	for _, name := range []string{
		"manifest.json", "OpenPatch.admx", "en-US/OpenPatch.adml",
		"install-openpatch.ps1", "README.txt", "openpatch-root-ca.pem",
	} {
		if _, ok := files[name]; !ok {
			t.Fatalf("missing %s in %v", name, nameList(files))
		}
	}
	if !strings.Contains(files["install-openpatch.ps1"], "op_enroll_test") {
		t.Fatal("startup script does not embed the enrollment token")
	}
	if !strings.Contains(files["OpenPatch.admx"], "patch.internal.lan") {
		t.Fatal("template does not embed the server URL")
	}
	if !strings.Contains(files["OpenPatch.admx"], `defaultItem="2"`) {
		t.Fatal("template default does not follow the pilot ring")
	}
	if !strings.Contains(files["manifest.json"], "openpatch-gpo-v1") {
		t.Fatal("manifest format missing")
	}
}

func nameList(files map[string]string) []string {
	out := make([]string, 0, len(files))
	for name := range files {
		out = append(out, name)
	}
	return out
}
