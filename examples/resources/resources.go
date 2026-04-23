package resources

import (
	"path/filepath"
	"runtime"
)

var basepath string

func init() {
	_, currentFile, _, _ := runtime.Caller(0)
	basepath = filepath.Dir(currentFile)
}

func Path(filename string) string {
	if filepath.IsAbs(filename) {
		return filename
	}
	return filepath.Join(basepath, filename)
}
