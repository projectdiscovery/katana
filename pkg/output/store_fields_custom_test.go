package output

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/stretchr/testify/require"
)

func TestStoreFieldsWritesOnlyRequestedCustomField(t *testing.T) {
	dir := t.TempDir()
	oldDir := storeFieldDir
	storeFieldDir = dir
	t.Cleanup(func() { storeFieldDir = oldDir })
	setCustomField(CustomFieldConfig{Name: "sf_email"})
	setCustomField(CustomFieldConfig{Name: "sf_phone"})
	t.Cleanup(func() {
		customFieldsMu.Lock()
		delete(CustomFieldsMap, "sf_email")
		delete(CustomFieldsMap, "sf_phone")
		customFieldsMu.Unlock()
	})

	result := &Result{Request: &navigation.Request{
		URL:          "https://example.com/contact",
		CustomFields: map[string][]string{"sf_email": {"a@example.com"}, "sf_phone": {"555-0100"}},
	}}
	storeFields(result, []string{"sf_email"})

	require.FileExists(t, filepath.Join(dir, "https_example.com_sf_email.txt"))
	_, err := os.Stat(filepath.Join(dir, "https_example.com_sf_phone.txt"))
	require.True(t, os.IsNotExist(err), "sf_phone was not requested but was written")
}

func TestStoreFieldsCustomFieldWrittenOnce(t *testing.T) {
	dir := t.TempDir()
	oldDir := storeFieldDir
	storeFieldDir = dir
	t.Cleanup(func() { storeFieldDir = oldDir })
	setCustomField(CustomFieldConfig{Name: "sf_a"})
	setCustomField(CustomFieldConfig{Name: "sf_b"})
	t.Cleanup(func() {
		customFieldsMu.Lock()
		delete(CustomFieldsMap, "sf_a")
		delete(CustomFieldsMap, "sf_b")
		customFieldsMu.Unlock()
	})
	result := &Result{Request: &navigation.Request{
		URL:          "https://example.com/",
		CustomFields: map[string][]string{"sf_a": {"one"}, "sf_b": {"two"}},
	}}
	storeFields(result, []string{"sf_a", "sf_b"})
	data, err := os.ReadFile(filepath.Join(dir, "https_example.com_sf_a.txt"))
	require.NoError(t, err)
	require.Equal(t, "one\n", string(data))
}
