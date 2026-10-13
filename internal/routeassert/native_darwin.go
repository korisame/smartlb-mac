//go:build darwin && cgo

package routeassert

/*
#cgo LDFLAGS: -framework SystemConfiguration -framework CoreFoundation
#include <CoreFoundation/CoreFoundation.h>
#include <SystemConfiguration/SystemConfiguration.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
// Apple SPI, present since macOS 10.8. This assertion belongs to this
// SCNetworkInterfaceRef instance; releasing it or exiting clears it.
extern Boolean SCNetworkInterfaceSetPrimaryRank(SCNetworkInterfaceRef, uint32_t);
extern uint32_t SCNetworkInterfaceGetPrimaryRank(SCNetworkInterfaceRef);
static SCNetworkInterfaceRef rank_open(const char *device) {
 CFArrayRef all=SCNetworkInterfaceCopyAll();
 SCNetworkInterfaceRef found=NULL;
 for(CFIndex n=0;all && n<CFArrayGetCount(all);n++) {
  SCNetworkInterfaceRef i=CFArrayGetValueAtIndex(all,n);
  CFStringRef name=SCNetworkInterfaceGetBSDName(i);
  char b[128];
  if(name && CFStringGetCString(name,b,sizeof(b),kCFStringEncodingUTF8) && !strcmp(b,device)) {found=(SCNetworkInterfaceRef)CFRetain(i);break;}
 }
 if(all) CFRelease(all);
 return found;
}
static int rank_set(SCNetworkInterfaceRef ref,uint32_t rank) {
 return SCNetworkInterfaceSetPrimaryRank(ref,rank) && SCNetworkInterfaceGetPrimaryRank(ref)==rank;
}
static int rank_close(SCNetworkInterfaceRef ref) {
 int ok=rank_set(ref,0);
 CFRelease(ref);
 return ok;
}
*/
import "C"

import (
	"fmt"
	"net"
	"strings"
	"unsafe"
)

type nativeAssertion struct{ ref C.SCNetworkInterfaceRef }

func NativeOpen(device string, rank uint32) (Assertion, error) {
	// Requests can only affect an existing, addressed physical NIC. There
	// is no command execution or generic privileged network-setting API.
	if rank != First && rank != Scoped {
		return nil, fmt.Errorf("invalid rank")
	}
	for _, p := range []string{"lo", "utun", "ppp", "ipsec", "gif", "stf", "awdl", "llw", "anpi", "ap", "vmnet", "vboxnet", "bridge"} {
		if strings.HasPrefix(device, p) {
			return nil, fmt.Errorf("virtual interface denied")
		}
	}
	i, err := net.InterfaceByName(device)
	if err != nil || i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
		return nil, fmt.Errorf("interface unavailable")
	}
	addresses, err := i.Addrs()
	addressed := false
	for _, a := range addresses {
		if ip, ok := a.(*net.IPNet); ok && ip.IP.To4() != nil && !ip.IP.IsLinkLocalUnicast() {
			addressed = true
		}
	}
	if err != nil || !addressed {
		return nil, fmt.Errorf("DHCP interface not ready")
	}
	cdev := C.CString(device)
	defer C.free(unsafe.Pointer(cdev))
	ref := C.rank_open(cdev)
	if ref == 0 {
		return nil, fmt.Errorf("physical interface not found")
	}
	a := &nativeAssertion{ref: ref}
	if err = a.Set(rank); err != nil {
		C.CFRelease(C.CFTypeRef(ref))
		return nil, err
	}
	return a, nil
}
func (a *nativeAssertion) Set(rank uint32) error {
	if a.ref == 0 || C.rank_set(a.ref, C.uint32_t(rank)) == 0 {
		return fmt.Errorf("macOS rejected interface rank assertion (root required)")
	}
	return nil
}
func (a *nativeAssertion) Close() error {
	if a.ref == 0 {
		return nil
	}
	ok := C.rank_close(a.ref)
	a.ref = 0
	if ok == 0 {
		return fmt.Errorf("rank clear failed; assertion reference released")
	}
	return nil
}
