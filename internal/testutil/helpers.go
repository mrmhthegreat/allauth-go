package testutil

import (
	"context"
	"io"
	"net/http"
)

func readAll(resp *http.Response) string {
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

func nil2ctx() context.Context { return context.Background() }
