# Local destinations through SOCKS

Java applications can discover a device by UDP and then send the TCP connection
through the system SOCKS proxy, even when the operating system has a matching
proxy exception. A LAN adapter without Internet must still be able to carry that
connection. Binding it to an admitted WAN interface made local TCP fail with
`SOCKS: Host unreachable`.

The proxy now sends literal RFC1918, loopback and link-local IPv4 destinations,
and loopback, unique-local and link-local IPv6 destinations, through the kernel
route without a WAN interface lease. IPv4-mapped IPv6 addresses are canonicalized
first. This path has bounded connect admission, a cancellable five-second connect
deadline, SOCKS error replies and a cancellable bidirectional relay that preserves
half-close. It does not consume WAN health or usage accounting. Scoped IPv6 link
local addresses still need a usable scope; this change does not invent one.

Public destinations and hostname resolution continue through the existing WAN
pipeline. The new rule applies to literal IP destinations, not every hostname
that might resolve to a private address.

System proxy enable merges required local exceptions with the user's existing
list. Disable leaves that list intact. An unreadable or malformed list is never
replaced; the standard networksetup message for an empty list is recognized.

The LAN regression uses an ordinary production-configured Server with zero WAN
interfaces, a mapped loopback address and a real TCP roundtrip after client FIN.
Classifier and resolver calls fail that test if invoked. Separate checks cover
address classes, refusal replies and cancellation. Legacy WAN fixtures explicitly
retain their synthetic loopback-as-WAN route; the production default is unchanged
in tests. Full verification remains `make verify`.
