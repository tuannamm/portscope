package process

/*
#include <libproc.h>
#include <sys/proc_info.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

static int cwd(int pid, char *out, int *err) { struct proc_vnodepathinfo v; int n=proc_pidinfo(pid,PROC_PIDVNODEPATHINFO,0,&v,sizeof(v)); if(n != sizeof(v)){*err=errno;return 0;} strlcpy(out,v.pvi_cdir.vip_path,PROC_PIDPATHINFO_MAXSIZE);return 1; }
*/
import "C"
import (
	"fmt"
	"github.com/tuannamm/portscope/internal/detect"
	"github.com/tuannamm/portscope/internal/model"
	"golang.org/x/sys/unix"
	"os/user"
	"path/filepath"
	"strconv"
	"time"
	"unsafe"
)

func Lookup(pid int) model.Holder {
	h := model.Holder{PID: pid}
	k, e := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if e != nil || k == nil {
		r := fmt.Sprintf("process metadata unavailable: %v", e)
		h.Name = model.Unknown[string](r)
		h.UID = model.Unknown[uint32](r)
		h.User = model.Unknown[string](r)
		h.PPID = model.Unknown[int](r)
		h.Start = model.Unknown[time.Time](r)
	} else {
		name := unix.ByteSliceToString(k.Proc.P_comm[:])
		if len(name) >= len(k.Proc.P_comm)-1 {
			h.Name = model.Known(name)
			h.Name.Note = "truncated"
		} else {
			h.Name = model.Known(name)
		}
		uid := k.Eproc.Ucred.Uid
		h.UID = model.Known(uid)
		h.PPID = model.Known(int(k.Eproc.Ppid))
		h.Start = model.Known(time.Unix(k.Proc.P_starttime.Sec, int64(k.Proc.P_starttime.Usec)*1000))
		u, e := user.LookupId(strconv.FormatUint(uint64(uid), 10))
		if e != nil {
			h.User = model.Unknown[string](e.Error())
		} else {
			h.User = model.Known(u.Username)
		}
	}
	pathbuf := make([]byte, C.PROC_PIDPATHINFO_MAXSIZE)
	n, pathErr := C.proc_pidpath(C.int(pid), unsafe.Pointer(&pathbuf[0]), C.uint32_t(len(pathbuf)))
	if n <= 0 {
		h.Executable = model.Unknown[string](fmt.Sprintf("executable unavailable: %v", pathErr))
	} else {
		h.Executable = model.Known(C.GoString((*C.char)(unsafe.Pointer(&pathbuf[0]))))
		if h.Name.Reason != "" || h.Name.Note != "" {
			h.Name = model.Known(filepath.Base(h.Executable.Value))
		}
	}
	buf := make([]byte, 4096)
	var errno C.int
	if C.cwd(C.int(pid), (*C.char)(unsafe.Pointer(&buf[0])), &errno) == 0 {
		h.Cwd = model.Unknown[string](fmt.Sprintf("cwd unavailable (errno %d)", errno))
	} else {
		h.Cwd = model.Known(C.GoString((*C.char)(unsafe.Pointer(&buf[0]))))
	}
	if h.Cwd.Reason != "" {
		h.Branch = model.Unknown[string](h.Cwd.Reason)
	} else if b, e := Branch(h.Cwd.Value); e != nil {
		h.Branch = model.Unknown[string](e.Error())
	} else {
		h.Branch = model.Known(b)
	}
	b, e := unix.SysctlRaw("kern.procargs2", pid)
	if e == nil {
		var args []string
		_, args, e = ParseArgs(b)
		if e == nil {
			h.Argv = model.Known(args)
			if a := detect.App(h.Executable.Value, args); a != "" {
				h.App = model.Known(a)
			} else {
				h.App = model.Unknown[string]("no recognized app")
			}
		}
	}
	if e != nil {
		r := "argv unavailable: " + e.Error()
		h.Argv = model.Unknown[[]string](r)
		h.App = model.Unknown[string](r)
		if a := detect.App(h.Executable.Value, nil); a != "" {
			h.App = model.Known(a)
		}
	}
	return h
}
