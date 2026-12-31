//go:build linux

package directl3

import (
	"encoding/binary"
	"net"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// ReadTCPSample queries Linux TCP_INFO and TCP_MAXSEG on conn.
//
// TCP_INFO and TCP_MAXSEG are fetched independently: a TCP_MAXSEG failure never
// discards an otherwise valid TCP_INFO sample (falling back to tcpi_snd_mss).
// DeliveryRateBps is returned in bit/s (tcpi_delivery_rate * 8).
func ReadTCPSample(conn net.Conn) (TCPSample, error) {
	tc, ok := conn.(*net.TCPConn)
	if !ok || tc == nil {
		return TCPSample{}, ErrTCPInfoUnavailable
	}

	raw, err := tc.SyscallConn()
	if err != nil {
		return TCPSample{}, err
	}

	var info unix.TCPInfo
	var infoLen uint32
	var infoErr error
	var maxSeg int
	var maxSegErr error

	ctrlErr := raw.Control(func(fd uintptr) {
		ifd := int(fd)
		vallen := uint32(unsafe.Sizeof(info))
		_, _, errno := unix.Syscall6(
			unix.SYS_GETSOCKOPT,
			uintptr(ifd),
			uintptr(unix.IPPROTO_TCP),
			uintptr(unix.TCP_INFO),
			uintptr(unsafe.Pointer(&info)),
			uintptr(unsafe.Pointer(&vallen)),
			0,
		)
		if errno != 0 {
			infoErr = errno
			return
		}
		infoLen = vallen

		// Read TCP_MAXSEG independently; errors here do not invalidate TCP_INFO.
		maxSeg, maxSegErr = unix.GetsockoptInt(ifd, unix.IPPROTO_TCP, unix.TCP_MAXSEG)
	})
	if ctrlErr != nil {
		return TCPSample{}, ctrlErr
	}
	if infoErr != nil {
		return TCPSample{}, infoErr
	}

	sample := TCPSample{
		At:    time.Now(),
		Valid: true,
	}

	hasField := func(offset, size uintptr) bool {
		return uintptr(infoLen) >= offset+size
	}

	if hasField(unsafe.Offsetof(info.Rto), unsafe.Sizeof(info.Rto)) {
		sample.RTOUs = info.Rto
	}
	if maxSegErr == nil && maxSeg > 0 {
		sample.MSS = uint32(maxSeg)
	} else if hasField(unsafe.Offsetof(info.Snd_mss), unsafe.Sizeof(info.Snd_mss)) {
		sample.MSS = info.Snd_mss
	}
	if hasField(unsafe.Offsetof(info.Unacked), unsafe.Sizeof(info.Unacked)) {
		sample.Unacked = info.Unacked
	}
	if hasField(unsafe.Offsetof(info.Last_data_recv), unsafe.Sizeof(info.Last_data_recv)) {
		sample.LastDataRecvMs = info.Last_data_recv
	}
	if hasField(unsafe.Offsetof(info.Rtt), unsafe.Sizeof(info.Rtt)) {
		sample.SRTTUs = info.Rtt
	}
	if hasField(unsafe.Offsetof(info.Rttvar), unsafe.Sizeof(info.Rttvar)) {
		sample.RTTVarUs = info.Rttvar
	}
	if hasField(unsafe.Offsetof(info.Snd_cwnd), unsafe.Sizeof(info.Snd_cwnd)) {
		sample.SndCwnd = info.Snd_cwnd
	}
	if hasField(unsafe.Offsetof(info.Total_retrans), unsafe.Sizeof(info.Total_retrans)) {
		sample.TotalRetrans = info.Total_retrans
	}
	if hasField(unsafe.Offsetof(info.Bytes_acked), unsafe.Sizeof(info.Bytes_acked)) {
		sample.BytesAcked = info.Bytes_acked
	}
	if hasField(unsafe.Offsetof(info.Bytes_received), unsafe.Sizeof(info.Bytes_received)) {
		sample.BytesReceived = info.Bytes_received
	}
	if hasField(unsafe.Offsetof(info.Notsent_bytes), unsafe.Sizeof(info.Notsent_bytes)) {
		sample.NotsentBytes = info.Notsent_bytes
	}
	if hasField(unsafe.Offsetof(info.Min_rtt), unsafe.Sizeof(info.Min_rtt)) {
		sample.MinRTTUs = info.Min_rtt
	}
	if hasField(unsafe.Offsetof(info.Data_segs_out), unsafe.Sizeof(info.Data_segs_out)) {
		sample.DataSegsOut = info.Data_segs_out
	}
	if hasField(unsafe.Offsetof(info.Delivery_rate), unsafe.Sizeof(info.Delivery_rate)) {
		sample.DeliveryRateBps = info.Delivery_rate * 8
	}
	if hasField(unsafe.Offsetof(info.Bytes_retrans), unsafe.Sizeof(info.Bytes_retrans)) {
		sample.BytesRetrans = info.Bytes_retrans
	}

	// Linux struct tcp_info stores tcpi_delivery_rate_app_limited:1 in byte 7
	// (the second padding byte between Options at offset 5 and Rto at offset 8).
	if infoLen >= 8 && unsafe.Offsetof(info.Rto) == 8 {
		rawHdr := (*[8]byte)(unsafe.Pointer(&info))
		sample.AppLimited = tcpInfoAppLimited(rawHdr[7])
	}

	return sample, nil
}

func tcpInfoAppLimited(flagsByte byte) bool {
	var probe [2]byte
	binary.NativeEndian.PutUint16(probe[:], 1)
	if probe[0] == 1 {
		// Little-endian (amd64, arm64, etc.): bit 0 is tcpi_delivery_rate_app_limited.
		return flagsByte&0x01 != 0
	}
	// Big-endian: first bitfield occupies MSB (bit 7).
	return flagsByte&0x80 != 0
}
