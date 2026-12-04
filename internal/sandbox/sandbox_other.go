//go:build !linux

package sandbox

import "errors"

// MaybeLaunch does nothing outside Linux.
func MaybeLaunch() {}

// Run is unavailable outside Linux.
func Run(Options) (int, error) {
	return ExitInternal, errors.New("glassjail run requires Linux")
}
