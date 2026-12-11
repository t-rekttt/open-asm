package security

type IsolationOpts struct {
	ReadOnlyRootFS  bool
	NoNewPrivileges bool
	NetworkMode     string // bridge|none|host
	PidsLimit       int64
	// CapDrop: capabilities removed from Docker's default set. Scanners keep
	// what they use (NET_RAW for raw sockets, SETUID/SETGID for images that
	// drop root); these serve no scanning purpose and only widen what a
	// compromised tool can do inside its container.
	CapDrop []string
}

func DefaultIsolation() IsolationOpts {
	return IsolationOpts{
		ReadOnlyRootFS:  true,
		NoNewPrivileges: true,
		NetworkMode:     "bridge",
		PidsLimit:       1024,
		CapDrop:         []string{"AUDIT_WRITE", "MKNOD", "SETFCAP", "SETPCAP", "SYS_CHROOT"},
	}
}
