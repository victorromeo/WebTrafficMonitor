package engine

import (
	"os"
	"path/filepath"
	"strings"

	"webtrafficmonitor/parse"
)

// ProductsName is a file in the data folder with attacks on products that are
// newer than the program. It can only add to what is recognised.
const ProductsName = "attacks.txt"

// reloadProducts notices when the file changes. It counts for requests read
// from then on.
func (e *Engine) reloadProducts() {
	stamp := fileStamp(filepath.Join(e.dir, ProductsName))
	if stamp == e.prodStamp {
		return
	}
	e.prodStamp = stamp
	b, err := os.ReadFile(filepath.Join(e.dir, ProductsName))
	if err != nil && !os.IsNotExist(err) {
		e.Warn(ProductsName + ": " + err.Error())
		return
	}
	n, err := parse.UseProducts(strings.NewReader(string(b)))
	if err != nil {
		e.Warn(ProductsName + " is not in use: " + err.Error())
	} else if n > 0 {
		e.Warn(ProductsName + ": " + count(uint32(n), "further attack") + " in use")
	}
}
