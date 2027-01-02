package cli

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/crp"
	"github.com/spf13/cobra"
)

const (
	crpVerifyMaxArchiveBytes = int64(1 << 30)
	crpVerifyMaxJSONBytes    = int64(1 << 20)
)

func newCRPCommand() *cobra.Command {
	cmd := &cobra.Command{Use: "crp", Short: "Inspect and verify CRP packages"}
	var packageFile, rootsFile, sourcesFile, nowFlag string
	var highRisk bool
	verify := &cobra.Command{Use: "verify", Short: "Verify a local CRP package without installing or activating it", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		return runCRPVerify(cmd, packageFile, rootsFile, sourcesFile, nowFlag, highRisk)
	}}
	verify.Flags().StringVar(&packageFile, "package", "", "Path to a local .crp ZIP archive")
	verify.Flags().StringVar(&rootsFile, "trust-roots", "", "JSON file containing explicit trust roots")
	verify.Flags().StringVar(&sourcesFile, "sources", "", "JSON file containing explicit source registrations")
	verify.Flags().StringVar(&nowFlag, "now", "", "RFC3339 verification time")
	verify.Flags().BoolVar(&highRisk, "high-risk", false, "Apply the same high-risk signature threshold as crp stage")
	cmd.AddCommand(verify)
	cmd.AddCommand(newCRPActivateCommand())
	cmd.AddCommand(newCRPRollbackCommand())
	return cmd
}

func runCRPVerify(cmd *cobra.Command, packageFile, rootsFile, sourcesFile, nowFlag string, highRisk bool) error {
	packagePath := strings.TrimSpace(packageFile)
	trustPath := strings.TrimSpace(rootsFile)
	sourcesPath := strings.TrimSpace(sourcesFile)
	nowText := strings.TrimSpace(nowFlag)
	if packagePath == "" {
		return errors.New("--package is required")
	}
	if trustPath == "" {
		return errors.New("--trust-roots is required; default trust is disabled")
	}
	if sourcesPath == "" {
		return errors.New("--sources is required; default sources are disabled")
	}
	if nowText == "" {
		return errors.New("--now is required")
	}
	now, err := time.Parse(time.RFC3339, nowText)
	if err != nil {
		return fmt.Errorf("parse --now: %w", err)
	}
	archive, err := readBoundedFile(packagePath, crpVerifyMaxArchiveBytes)
	if err != nil {
		return fmt.Errorf("read CRP package: %w", err)
	}
	pkg, err := crp.ParseArchive(archive, crp.ArchiveOptions{MaxFiles: 64, MaxTotalBytes: crpVerifyMaxArchiveBytes, MaxManifestBytes: crpVerifyMaxJSONBytes, MaxArtifactBytes: crpVerifyMaxArchiveBytes, MaxSignaturesBytes: crpVerifyMaxJSONBytes})
	if err != nil {
		return err
	}
	roots, err := loadTrustRoots(trustPath)
	if err != nil {
		return err
	}
	registrations, err := loadSourceRegistrations(sourcesPath)
	if err != nil {
		return err
	}
	trust, err := crp.NewTrustStore(roots)
	if err != nil {
		return err
	}
	registry, err := crp.NewSourceRegistry(registrations)
	if err != nil {
		return err
	}
	result, err := crp.Import(pkg, crp.ImportOptions{MaxManifestBytes: crpVerifyMaxJSONBytes, MaxArtifactBytes: crpVerifyMaxArchiveBytes, SourceRegistry: registry, TrustStore: trust, Now: now, HighRisk: highRisk})
	if err != nil {
		return err
	}
	out := cmd.OutOrStdout()
	_, _ = fmt.Fprintf(out, "manifest_identity: %s\n", result.ContentIdentity)
	_, _ = fmt.Fprintf(out, "signature_status: %s\n", result.SignatureReport.Status)
	_, _ = fmt.Fprintf(out, "signature_algorithm: %s\n", crp.SignatureAlgorithmMLDSA65)
	_, _ = fmt.Fprintf(out, "valid_signatures: %d\nrequired_signatures: %d\n", result.SignatureReport.ValidSignatures, result.SignatureReport.Required)
	_, _ = fmt.Fprintf(out, "artifact_size: %d\n", result.ArtifactSize)
	return nil
}

func readJSONFile(path string) ([]byte, error) {
	data, err := readBoundedFile(path, crpVerifyMaxJSONBytes)
	if err != nil {
		return nil, fmt.Errorf("read JSON file: %w", err)
	}
	return data, nil
}

func readBoundedFile(name string, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		return nil, errors.New("file size limit must be positive")
	}
	info, err := os.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", name)
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("%s exceeds size limit of %d bytes", name, maxBytes)
	}
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%s exceeds size limit of %d bytes", name, maxBytes)
	}
	return data, nil
}

func decodeStrict(data []byte, dst any) error {
	// Keep the existing integer nanosecond representation of max_validity
	// while rejecting duplicate, case-aliased and unknown fields.
	return jsonv2.Unmarshal(data, dst, jsonv2.RejectUnknownMembers(true), json.FormatDurationAsNano(true))
}

func loadTrustRoots(path string) ([]crp.TrustRoot, error) {
	data, err := readJSONFile(path)
	if err != nil {
		return nil, err
	}
	var roots []crp.TrustRoot
	if err := decodeStrict(data, &roots); err == nil {
		return roots, nil
	}
	var wrapper struct {
		TrustRoots []crp.TrustRoot `json:"trust_roots"`
	}
	if err := decodeStrict(data, &wrapper); err != nil {
		return nil, fmt.Errorf("parse trust roots JSON: %w", err)
	}
	return wrapper.TrustRoots, nil
}

func loadSourceRegistrations(path string) ([]crp.SourceRootRegistration, error) {
	data, err := readJSONFile(path)
	if err != nil {
		return nil, err
	}
	var registrations []crp.SourceRootRegistration
	if err := decodeStrict(data, &registrations); err == nil {
		return registrations, nil
	}
	var wrapper struct {
		Sources []crp.SourceRootRegistration `json:"sources"`
	}
	if err := decodeStrict(data, &wrapper); err != nil {
		return nil, fmt.Errorf("parse sources JSON: %w", err)
	}
	return wrapper.Sources, nil
}
