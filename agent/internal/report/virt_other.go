//go:build !linux

package report

import "context"

func detectVirtualization(context.Context) string { return "" }
