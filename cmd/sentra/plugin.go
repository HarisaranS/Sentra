package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"time"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
	"sentra/internal/evidence"
	"sentra/internal/scan"
)

var pluginID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

func runSignedPlugin(ctx context.Context, id, catalog, keyFile, signature string, report scan.Result) (bool, error) {
	if !pluginID.MatchString(id) || catalog == "" || keyFile == "" || signature == "" {
		return false, errors.New("plugin execution requires an ID, catalog, publisher key, and catalog attestation")
	}
	raw, err := readPublisherFile(catalog, pluginCatalogLimit, false)
	if err != nil {
		return false, err
	}
	proof, err := readPublisherFile(signature, pluginProofLimit, false)
	if err != nil {
		return false, err
	}
	key, err := evidence.ReadReportPublicKey(keyFile)
	if err != nil {
		return false, err
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(raw))
	if err := evidence.VerifyReportEnvelope(digest, proof, key); err != nil {
		return false, errors.New("plugin catalog signature did not verify")
	}
	var index pluginCatalog
	if json.Unmarshal(raw, &index) != nil || index.Schema != 1 || len(index.Plugins) > 256 || index.Plugins[id] == "" {
		return false, errors.New("plugin ID not present in signed schema version 1 catalog")
	}
	module, err := readPublisherFile(filepath.Join(filepath.Dir(catalog), id+".wasm"), pluginModuleLimit, false)
	if err != nil {
		return false, err
	}
	if fmt.Sprintf("%x", sha256.Sum256(module)) != index.Plugins[id] {
		return false, errors.New("plugin module does not match signed catalog digest")
	}
	input := pluginInputs(report)
	return evaluateWASM(ctx, module, input)
}

func pluginInputs(report scan.Result) [4]uint64 {
	value := [4]uint64{uint64(len(report.Findings))}
	if report.Vulnerabilities != nil {
		for _, item := range *report.Vulnerabilities {
			if item.Waiver == nil && !item.VEX.Suppresses() {
				value[1]++
				value[3] = max(value[3], uint64(min(100, max(0, item.Risk.Score))))
			}
		}
	}
	for _, item := range report.Misconfigurations {
		if item.Waiver == nil {
			value[2]++
		}
	}
	return value
}

func evaluateWASM(ctx context.Context, module []byte, input [4]uint64) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	config := wazero.NewRuntimeConfigInterpreter().WithMemoryLimitPages(32).WithCloseOnContextDone(true)
	runtime := wazero.NewRuntimeWithConfig(ctx, config)
	defer runtime.Close(context.Background())
	compiled, err := runtime.CompileModule(ctx, module)
	if err != nil {
		return false, fmt.Errorf("compile policy module: %w", err)
	}
	definition := compiled.ExportedFunctions()["sentra_policy_v1"]
	i32 := api.ValueTypeI32
	if definition == nil || !slices.Equal(definition.ParamTypes(), []api.ValueType{i32, i32, i32, i32}) ||
		!slices.Equal(definition.ResultTypes(), []api.ValueType{i32}) ||
		len(compiled.ImportedFunctions()) != 0 || len(compiled.ImportedMemories()) != 0 {
		return false, errors.New("plugin must export sentra_policy_v1(i32,i32,i32,i32) -> i32 and have no host imports")
	}
	instance, err := runtime.InstantiateModule(ctx, compiled, wazero.NewModuleConfig().WithStartFunctions())
	if err != nil {
		return false, fmt.Errorf("instantiate policy module: %w", err)
	}
	result, err := instance.ExportedFunction("sentra_policy_v1").Call(ctx, input[:]...)
	if err != nil {
		return false, fmt.Errorf("execute policy module: %w", err)
	}
	if len(result) != 1 || result[0] > 1 {
		return false, errors.New("plugin must return 0 (deny) or 1 (allow)")
	}
	return result[0] == 1, nil
}
