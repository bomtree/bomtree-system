package cache

import (
	"fmt"
	"os"

	"go.starlark.net/starlark"
	"go.starlark.net/syntax"

	"github.com/bomtree/bomtree-system/internal/store"
)

// TrustPolicy defines the trusted builder public keys and required signature quorum
// loaded from /etc/bomtree/keys.star (or an explicit --keys file).
type TrustPolicy struct {
	Keys   map[string]*store.Verifier
	Quorum int
}

var pureFileOptions = &syntax.FileOptions{
	Set:             true,
	While:           false,
	Recursion:       false,
	TopLevelControl: true,
}

// EvalTrustPolicy reads and evaluates a keys.star trust policy file.
func EvalTrustPolicy(path string) (*TrustPolicy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return EvalTrustPolicySource(path, data)
}

// EvalTrustPolicySource evaluates keys.star Starlark source bytes via pure starlark-go.
func EvalTrustPolicySource(filename string, src []byte) (*TrustPolicy, error) {
	var policy *TrustPolicy

	trustPolicyBuiltin := func(thread *starlark.Thread, fn *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		if policy != nil {
			return nil, fmt.Errorf("trust_policy(): declared more than once")
		}
		var (
			keysV  starlark.Value
			quorum = 1
		)
		if err := starlark.UnpackArgs(fn.Name(), args, kwargs,
			"keys", &keysV,
			"quorum?", &quorum,
		); err != nil {
			return nil, err
		}
		dict, ok := keysV.(*starlark.Dict)
		if !ok {
			return nil, fmt.Errorf("trust_policy(): keys must be a dict, got %s", keysV.Type())
		}
		rawKeys := make(map[string]string, dict.Len())
		for _, item := range dict.Items() {
			k, ok := item[0].(starlark.String)
			if !ok {
				return nil, fmt.Errorf("trust_policy(): keys dict keys must be strings, got %s", item[0].Type())
			}
			v, ok := item[1].(starlark.String)
			if !ok {
				return nil, fmt.Errorf("trust_policy(): keys[%q] must be a string, got %s", string(k), item[1].Type())
			}
			rawKeys[string(k)] = string(v)
		}
		if quorum < 1 {
			return nil, fmt.Errorf("trust_policy(): quorum must be >= 1, got %d", quorum)
		}
		parsed, err := store.ParsePublicKeys(rawKeys)
		if err != nil {
			return nil, fmt.Errorf("trust_policy(): %w", err)
		}
		policy = &TrustPolicy{
			Keys:   parsed,
			Quorum: quorum,
		}
		return starlark.None, nil
	}

	predeclared := starlark.StringDict{
		"trust_policy": starlark.NewBuiltin("trust_policy", trustPolicyBuiltin),
	}
	thread := &starlark.Thread{
		Name: "keys:" + filename,
		Load: func(_ *starlark.Thread, module string) (starlark.StringDict, error) {
			return nil, fmt.Errorf("load(%q) is not permitted in trust policy files", module)
		},
	}

	if _, err := starlark.ExecFileOptions(pureFileOptions, thread, filename, src, predeclared); err != nil {
		return nil, fmt.Errorf("evaluating trust policy %s: %w", filename, err)
	}
	if policy == nil {
		return nil, fmt.Errorf("trust policy %s did not call trust_policy()", filename)
	}
	return policy, nil
}
