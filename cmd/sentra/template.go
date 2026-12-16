package main

import (
	"bytes"
	"errors"
	"io"
	"text/template"

	"sentra/internal/scan"
)

type templateOutput struct{ buffer bytes.Buffer }

func (out *templateOutput) Write(data []byte) (int, error) {
	if len(data) > (16<<20)-out.buffer.Len() {
		return 0, errors.New("report template output exceeds 16 MiB")
	}
	return out.buffer.Write(data)
}

func renderTemplate(w io.Writer, filename string, result scan.Result) error {
	raw, err := readPublisherFile(filename, 64<<10, false)
	if err != nil {
		return err
	}
	compiled, err := template.New("report").Option("missingkey=error").Parse(string(raw))
	if err != nil {
		return err
	}
	// Use a data-only view so the template cannot call methods on the scan result.
	view := struct {
		Licenses          []scan.LicenseDeclaration
		Packages          []scan.Package
		Findings          []scan.Finding
		Misconfigurations []scan.Misconfiguration
		Vulnerabilities   []scan.Vulnerability
	}{Licenses: result.Licenses, Packages: result.Packages, Findings: result.Findings, Misconfigurations: result.Misconfigurations}
	if result.Vulnerabilities != nil {
		view.Vulnerabilities = *result.Vulnerabilities
	}
	var output templateOutput
	if err := compiled.Execute(&output, view); err != nil {
		return err
	}
	_, err = output.buffer.WriteTo(w)
	return err
}
