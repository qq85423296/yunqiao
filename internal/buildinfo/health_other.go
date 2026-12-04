//go:build !unix

package buildinfo

import (
	"context"
	"fmt"
	"io"
)

func listenUpdateHealth(_ context.Context, _ healthConfig, _ Info) (io.Closer, error) {
	return nil, fmt.Errorf("private update health requires a Unix domain socket")
}
