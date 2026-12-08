//go:build windows

package engine

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	winDivertLayerNetwork        uint32 = 0
	winDivertLayerNetworkForward uint32 = 1

	winDivertFlagSniff    uint64 = 0x0001
	winDivertFlagRecvOnly uint64 = 0x0004

	winDivertShutdownRecv uint32 = 1
	winDivertShutdownSend uint32 = 2
	winDivertShutdownBoth uint32 = 3

	winDivertParamQueueLength uint32 = 0
	winDivertParamQueueTime   uint32 = 1
	winDivertParamQueueSize   uint32 = 2

	winDivertQueueLengthMax uint64 = 16384
	winDivertQueueSizeMax   uint64 = 33554432

	winDivertBufSize = 40 + 0xFFFF
)

type winDivertAddress struct {
	Timestamp int64
	Flags     uint32
	Reserved2 uint32
	Data      [64]byte
}

type winDivertLib struct {
	once        sync.Once
	loadErr     error
	dllPath     string
	dll         *windows.LazyDLL
	open        *windows.LazyProc
	recv        *windows.LazyProc
	send        *windows.LazyProc
	shutdown    *windows.LazyProc
	close       *windows.LazyProc
	setParam    *windows.LazyProc
	compileFilt *windows.LazyProc
}

var wdLib winDivertLib

func resolveWinDivertDLLPath() string {
	if exe, err := os.Executable(); err == nil {
		if resolved, err := filepath.EvalSymlinks(exe); err == nil {
			exe = resolved
		}
		candidate := filepath.Join(filepath.Dir(exe), "WinDivert.dll")
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
	}
	if wd, err := os.Getwd(); err == nil {
		candidate := filepath.Join(wd, "WinDivert.dll")
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
	}
	return "WinDivert.dll"
}

func (l *winDivertLib) load() error {
	l.once.Do(func() {
		l.dllPath = resolveWinDivertDLLPath()
		l.dll = windows.NewLazyDLL(l.dllPath)
		if err := l.dll.Load(); err != nil {
			l.loadErr = fmt.Errorf("failed to load %s: %w", l.dllPath, err)
			return
		}
		l.open = l.dll.NewProc("WinDivertOpen")
		l.recv = l.dll.NewProc("WinDivertRecv")
		l.send = l.dll.NewProc("WinDivertSend")
		l.shutdown = l.dll.NewProc("WinDivertShutdown")
		l.close = l.dll.NewProc("WinDivertClose")
		l.setParam = l.dll.NewProc("WinDivertSetParam")
		l.compileFilt = l.dll.NewProc("WinDivertHelperCompileFilter")
		for _, p := range []*windows.LazyProc{
			l.open, l.recv, l.send, l.shutdown, l.close, l.setParam, l.compileFilt,
		} {
			if err := p.Find(); err != nil {
				l.loadErr = fmt.Errorf("missing export in %s: %w", l.dllPath, err)
				return
			}
		}
	})
	return l.loadErr
}

func checkWinDivert() error {
	if err := wdLib.load(); err != nil {
		return fmt.Errorf("WinDivert.dll could not be loaded (%v). Extract fmmon.exe, WinDivert.dll, and WinDivert64.sys into the same folder", err)
	}
	if filepath.IsAbs(wdLib.dllPath) {
		sysPath := filepath.Join(filepath.Dir(wdLib.dllPath), "WinDivert64.sys")
		if _, err := os.Stat(sysPath); err != nil {
			return fmt.Errorf("WinDivert64.sys is missing next to %s. Extract all files from the release zip together", wdLib.dllPath)
		}
	}
	return nil
}

func compileWinDivertFilter(filter string, layer uint32) error {
	if err := wdLib.load(); err != nil {
		return err
	}
	filterPtr, err := windows.BytePtrFromString(filter)
	if err != nil {
		return err
	}
	var errStrPtr *byte
	var errPos uint32
	r1, _, callErr := wdLib.compileFilt.Call(
		uintptr(unsafe.Pointer(filterPtr)),
		uintptr(layer),
		0,
		0,
		uintptr(unsafe.Pointer(&errStrPtr)),
		uintptr(unsafe.Pointer(&errPos)),
	)
	runtime.KeepAlive(filterPtr)
	if r1 == 0 {
		if errStrPtr != nil {
			return fmt.Errorf("invalid WinDivert filter at %d: %s", errPos, windows.BytePtrToString(errStrPtr))
		}
		return fmt.Errorf("invalid WinDivert filter at %d: %w", errPos, callErr)
	}
	return nil
}

type winDivertHandle struct {
	mu     sync.Mutex
	handle windows.Handle
	closed bool
}

func openWinDivert(filter string, layer uint32, priority int16, flags uint64) (*winDivertHandle, error) {
	if err := wdLib.load(); err != nil {
		return nil, err
	}
	filterPtr, err := windows.BytePtrFromString(filter)
	if err != nil {
		return nil, err
	}
	r1, _, callErr := wdLib.open.Call(
		uintptr(unsafe.Pointer(filterPtr)),
		uintptr(layer),
		uintptr(uint16(priority)),
		uintptr(flags),
	)
	runtime.KeepAlive(filterPtr)
	if r1 == 0 || r1 == uintptr(windows.InvalidHandle) {
		return nil, formatWinDivertOpenError(callErr)
	}
	return &winDivertHandle{handle: windows.Handle(r1)}, nil
}

func formatWinDivertOpenError(err error) error {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		switch errno {
		case windows.ERROR_FILE_NOT_FOUND:
			return fmt.Errorf("WinDivert64.sys not found next to WinDivert.dll: %w", err)
		case windows.ERROR_ACCESS_DENIED:
			return fmt.Errorf("WinDivert requires Administrator privileges: %w", err)
		case 577:
			return fmt.Errorf("WinDivert driver signature rejected by Windows: %w", err)
		case 1275:
			return fmt.Errorf("WinDivert driver was blocked by security software or virtualization: %w", err)
		case 1753:
			return fmt.Errorf("Windows Base Filtering Engine (BFE) service is disabled: %w", err)
		}
	}
	return fmt.Errorf("WinDivertOpen failed: %w", err)
}

func (w *winDivertHandle) recv(buf []byte, addr *winDivertAddress) (int, error) {
	if len(buf) == 0 {
		return 0, errors.New("empty receive buffer")
	}
	var recvLen uint32
	r1, _, callErr := wdLib.recv.Call(
		uintptr(w.handle),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(uint32(len(buf))),
		uintptr(unsafe.Pointer(&recvLen)),
		uintptr(unsafe.Pointer(addr)),
	)
	if r1 == 0 {
		return 0, callErr
	}
	return int(recvLen), nil
}

func (w *winDivertHandle) send(pkt []byte, addr *winDivertAddress) (int, error) {
	if len(pkt) == 0 {
		return 0, nil
	}
	var sendLen uint32
	r1, _, callErr := wdLib.send.Call(
		uintptr(w.handle),
		uintptr(unsafe.Pointer(&pkt[0])),
		uintptr(uint32(len(pkt))),
		uintptr(unsafe.Pointer(&sendLen)),
		uintptr(unsafe.Pointer(addr)),
	)
	if r1 == 0 {
		return 0, callErr
	}
	return int(sendLen), nil
}

func (w *winDivertHandle) setParam(param uint32, value uint64) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return errors.New("WinDivert handle closed")
	}
	r1, _, callErr := wdLib.setParam.Call(
		uintptr(w.handle),
		uintptr(param),
		uintptr(value),
	)
	if r1 == 0 {
		return callErr
	}
	return nil
}

func (w *winDivertHandle) shutdown(how uint32) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	r1, _, callErr := wdLib.shutdown.Call(
		uintptr(w.handle),
		uintptr(how),
	)
	if r1 == 0 {
		return callErr
	}
	return nil
}

func (w *winDivertHandle) close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	w.closed = true
	r1, _, callErr := wdLib.close.Call(uintptr(w.handle))
	if r1 == 0 {
		return callErr
	}
	return nil
}
