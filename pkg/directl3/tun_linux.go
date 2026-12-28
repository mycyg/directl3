//go:build linux

package directl3

import (
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	tunDevicePath = "/dev/net/tun"
	ifNameSize    = 16
)

type ifReqFlags struct {
	Name  [ifNameSize]byte
	Flags uint16
	_     [22]byte
}

type ifReqMTU struct {
	Name [ifNameSize]byte
	MTU  int32
	_    [20]byte
}

type linuxTun struct {
	file *os.File
	name string
	mtu  int
}

// OpenTUN opens or attaches to a Linux /dev/net/tun device with IFF_TUN|IFF_NO_PI.
//
// Privilege-minimal behavior:
//   - If the TUN interface was pre-created as a persistent tun owned by the
//     daemon's uid/gid (e.g. `ip tuntap add dev tun-dl3 mode tun group nogroup`
//     for gid 65534 on a Linux host), TUNSETIFF succeeds without root/CAP_NET_ADMIN
//     and this function will NOT fail if MTU/link configuration returns EPERM.
//   - If running as root (euid == 0), MTU is applied (when different) and if cidr
//     is non-empty, IP address and link-up are configured automatically.
func OpenTUN(name string, mtu int, cidr string) (TunDevice, error) {
	if len(name) == 0 || len(name) >= ifNameSize {
		return nil, fmt.Errorf("invalid tun name %q: must be 1..%d chars", name, ifNameSize-1)
	}

	// Open with O_NONBLOCK so os.NewFile registers with Go's epoll netpoller,
	// allowing Close() to cleanly unblock concurrent ReadPacket() calls.
	fd, err := unix.Open(tunDevicePath, unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", tunDevicePath, err)
	}

	var req ifReqFlags
	copy(req.Name[:], name)
	req.Flags = unix.IFF_TUN | unix.IFF_NO_PI

	_, _, errno := unix.Syscall(
		unix.SYS_IOCTL,
		uintptr(fd),
		uintptr(unix.TUNSETIFF),
		uintptr(unsafe.Pointer(&req)),
	)
	if errno != 0 {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("ioctl TUNSETIFF(%s): %w", name, errno)
	}

	actualName := unix.ByteSliceToString(req.Name[:])
	if actualName == "" {
		actualName = name
	}

	// Query/set MTU best-effort without breaking unprivileged persistent TUN attach.
	effectiveMTU := mtu
	if curMTU, err := getIfMTU(actualName); err == nil {
		if mtu > 0 && curMTU != mtu {
			if err := setIfMTU(actualName, mtu); err != nil {
				if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
					log.Printf("tun %s: attached unprivileged (keeping existing MTU %d; requested %d)", actualName, curMTU, mtu)
					effectiveMTU = curMTU
				} else {
					_ = unix.Close(fd)
					return nil, fmt.Errorf("set MTU %d on %s: %w", mtu, actualName, err)
				}
			}
		} else if curMTU > 0 {
			effectiveMTU = curMTU
		}
	}

	// Optional IP/link setup only when explicitly requested and running as root.
	if cidr != "" {
		if os.Geteuid() == 0 {
			if err := configureLinuxTun(actualName, effectiveMTU, cidr); err != nil {
				_ = unix.Close(fd)
				return nil, err
			}
		} else {
			log.Printf("tun %s: non-root (euid=%d), skipping tun_cidr=%s configuration (expect pre-configured TUN)", actualName, os.Geteuid(), cidr)
		}
	}

	f := os.NewFile(uintptr(fd), tunDevicePath)
	return &linuxTun{
		file: f,
		name: actualName,
		mtu:  effectiveMTU,
	}, nil
}

func getIfMTU(name string) (int, error) {
	sfd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	defer unix.Close(sfd)

	var req ifReqMTU
	copy(req.Name[:], name)
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(sfd), uintptr(unix.SIOCGIFMTU), uintptr(unsafe.Pointer(&req)))
	if errno != 0 {
		return 0, errno
	}
	return int(req.MTU), nil
}

func setIfMTU(name string, mtu int) error {
	sfd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(sfd)

	var req ifReqMTU
	copy(req.Name[:], name)
	req.MTU = int32(mtu)
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(sfd), uintptr(unix.SIOCSIFMTU), uintptr(unsafe.Pointer(&req)))
	if errno != 0 {
		return errno
	}
	return nil
}

func configureLinuxTun(name string, mtu int, cidr string) error {
	if out, err := exec.Command("ip", "addr", "replace", cidr, "dev", name).CombinedOutput(); err != nil {
		return fmt.Errorf("ip addr replace %s dev %s: %v (%s)", cidr, name, err, string(out))
	}
	args := []string{"link", "set", "dev", name, "up"}
	if mtu > 0 {
		args = []string{"link", "set", "dev", name, "mtu", strconv.Itoa(mtu), "up"}
	}
	if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("ip %v: %v (%s)", args, err, string(out))
	}
	return nil
}

func (t *linuxTun) Name() string { return t.name }
func (t *linuxTun) MTU() int     { return t.mtu }

func (t *linuxTun) ReadPacket(buf []byte) (int, error) {
	return t.file.Read(buf)
}

func (t *linuxTun) WritePacket(pkt []byte) (int, error) {
	return t.file.Write(pkt)
}

func (t *linuxTun) Close() error {
	return t.file.Close()
}
