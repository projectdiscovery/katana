package output

import (
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/utils/extensions"
	"github.com/stretchr/testify/require"
)

// TestCustomFieldsConcurrentAccess guards against the concurrent map access
// regression reported in issue #1698: initializing multiple writers while the
// custom fields map is read must not race.
func TestCustomFieldsConcurrentAccess(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "field-config-*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("- name: testfield\n  type: regex\n  part: response\n  regex: [\"(x)\"]\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w, err := New(Options{FieldConfig: f.Name()})
			if err == nil {
				_ = w.Close()
			}
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			CustomFieldsSnapshot()
		}()
	}
	wg.Wait()
}

func TestLoadCustomFieldsRejectsNegativeGroup(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "field-config-*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("- name: badgroup\n  type: regex\n  part: body\n  group: -1\n  regex: [\"(x)\"]\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	if err := loadCustomFields(f.Name(), ""); err == nil {
		t.Fatal("expected error for negative custom field group index, got nil")
	}
}

func TestLoadCustomFieldsRegistersOnlyRequestedFields(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "field-config.yaml")
	content := `- name: email
  type: regex
  part: response
  regex:
    - '([a-zA-Z0-9._-]+@[a-zA-Z0-9._-]+\.[a-zA-Z0-9_-]+)'
- name: phone
  type: regex
  part: body
  regex:
    - '(\d{3}-\d{4})'
`
	require.NoError(t, os.WriteFile(cfg, []byte(content), 0o644))
	t.Cleanup(func() { setCustomFields(make(map[string]CustomFieldConfig)) })

	validator := extensions.NewValidator(nil, nil, true)

	// Explicit -field registers only the requested custom field.
	w, err := New(Options{FieldConfig: cfg, Fields: "email", ExtensionValidator: validator})
	require.NoError(t, err)
	require.NoError(t, w.Close())
	require.True(t, hasCustomField("email"))
	require.False(t, hasCustomField("phone"))

	// Plain crawl registers no custom fields and clears earlier registrations.
	w, err = New(Options{FieldConfig: cfg, ExtensionValidator: validator})
	require.NoError(t, err)
	require.NoError(t, w.Close())
	require.Empty(t, CustomFieldsSnapshot())

	// -store-field registers only the requested stored custom field.
	w, err = New(Options{FieldConfig: cfg, StoreFields: "phone", StoreFieldDir: t.TempDir(), ExtensionValidator: validator})
	require.NoError(t, err)
	require.NoError(t, w.Close())
	require.False(t, hasCustomField("email"))
	require.True(t, hasCustomField("phone"))

	// -output-template referencing a custom field registers that field.
	w, err = New(Options{FieldConfig: cfg, OutputTemplate: "{{email}} - {{url}}", ExtensionValidator: validator})
	require.NoError(t, err)
	require.NoError(t, w.Close())
	require.True(t, hasCustomField("email"))
	require.False(t, hasCustomField("phone"))

	// -output-template referencing only built-in fields registers no custom fields.
	w, err = New(Options{FieldConfig: cfg, OutputTemplate: "{{url}}", ExtensionValidator: validator})
	require.NoError(t, err)
	require.NoError(t, w.Close())
	require.Empty(t, CustomFieldsSnapshot())
}

func TestPlainScreenDoesNotDuplicateURLForStoreFieldsCarrier(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "field-config.yaml")
	require.NoError(t, os.WriteFile(cfg, []byte("- name: email\n  type: regex\n  part: response\n  regex:\n    - '([a-zA-Z0-9._-]+@[a-zA-Z0-9._-]+\\.[a-zA-Z0-9_-]+)'\n"), 0o644))
	t.Cleanup(func() { setCustomFields(make(map[string]CustomFieldConfig)) })

	outPath := filepath.Join(dir, "out.txt")
	storeDir := filepath.Join(dir, "fields")
	w, err := New(Options{
		FieldConfig:        cfg,
		StoreFields:        "url,email",
		StoreFieldDir:      storeDir,
		OutputFile:         outPath,
		ExtensionValidator: extensions.NewValidator(nil, nil, true),
	})
	require.NoError(t, err)

	require.NoError(t, w.Write(&Result{
		Request:  &navigation.Request{URL: "https://example.com/contact"},
		Response: &navigation.Response{Body: "a@example.com"},
	}))
	require.NoError(t, w.Write(&Result{
		Request: &navigation.Request{
			URL:          "https://example.com/contact",
			CustomFields: map[string][]string{"email": {"a@example.com"}},
		},
	}))
	require.NoError(t, w.Close())

	outData, err := os.ReadFile(outPath)
	require.NoError(t, err)
	require.Equal(t, "https://example.com/contact\n", string(outData))

	urlField, err := os.ReadFile(filepath.Join(storeDir, "https_example.com_url.txt"))
	require.NoError(t, err)
	require.Equal(t, "https://example.com/contact\n", string(urlField))

	emailField, err := os.ReadFile(filepath.Join(storeDir, "https_example.com_email.txt"))
	require.NoError(t, err)
	require.Equal(t, "a@example.com\n", string(emailField))
}
