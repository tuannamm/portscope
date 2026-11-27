package scan

/*
#include <libproc.h>
#include <sys/proc_info.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <net/if.h>
#include <arpa/inet.h>
#include <stdlib.h>
#include <stdio.h>

#include <errno.h>
#include <string.h>
typedef struct { int pid,port; char proto[4],family[4],addr[INET6_ADDRSTRLEN+32]; } row;
typedef struct { row *rows; int count,capacity,restricted,errors; } result;
static void add(result *r, int pid, struct socket_fdinfo *s) {
 struct in_sockinfo *in; const char *proto;
 if(s->psi.soi_kind==SOCKINFO_TCP){in=&s->psi.soi_proto.pri_tcp.tcpsi_ini; if(s->psi.soi_proto.pri_tcp.tcpsi_state!=TSI_S_LISTEN)return;proto="tcp";}
 else if(s->psi.soi_kind==SOCKINFO_IN && s->psi.soi_protocol==IPPROTO_UDP){in=&s->psi.soi_proto.pri_in;proto="udp";} else return;
 if(s->psi.soi_family!=AF_INET && s->psi.soi_family!=AF_INET6)return;
 int port=ntohs(in->insi_lport);if(!port)return;
 if(r->count==r->capacity){int c=r->capacity?2*r->capacity:128;row *p=realloc(r->rows,c*sizeof(row));if(!p){r->errors++;return;}r->rows=p;r->capacity=c;}
 row *v=&r->rows[r->count];memset(v,0,sizeof(*v));v->pid=pid;v->port=port;strlcpy(v->proto,proto,sizeof(v->proto));
 int flags=in->insi_vflag;strlcpy(v->family,(flags & INI_IPV4) && (flags & INI_IPV6)?"46":s->psi.soi_family==AF_INET?"4":"6",sizeof(v->family));
 if(s->psi.soi_family==AF_INET)inet_ntop(AF_INET,&in->insi_laddr.ina_46.i46a_addr4,v->addr,sizeof(v->addr));else inet_ntop(AF_INET6,&in->insi_laddr.ina_6,v->addr,sizeof(v->addr));
 if(s->psi.soi_family==AF_INET6 && in->insi_v6.in6_ifindex && strncmp(v->addr,"fe80:",5)==0){char scope[IF_NAMESIZE+2], ifname[IF_NAMESIZE]; if(if_indextoname(in->insi_v6.in6_ifindex,ifname)) snprintf(scope,sizeof(scope),"%%%s",ifname); else snprintf(scope,sizeof(scope),"%%%u",in->insi_v6.in6_ifindex); strlcat(v->addr,scope,sizeof(v->addr));}
 r->count++;
}
static result scan_native(void){ result r={0}; int cap=proc_listpids(PROC_ALL_PIDS,0,NULL,0)+4096; int *p=NULL,n=0;for(int tries=0;tries<4;tries++){int *next=realloc(p,cap);if(!next){r.errors++;free(p);return r;}p=next;n=proc_listpids(PROC_ALL_PIDS,0,p,cap);if(n<=0){r.errors++;free(p);return r;}if(n<cap)break;cap*=2;if(tries==3)r.errors++;}
 for(int i=0;i<n/(int)sizeof(int);i++){int pid=p[i];if(pid<=0)continue;int sz=proc_pidinfo(pid,PROC_PIDLISTFDS,0,NULL,0);if(sz<=0){r.restricted++;continue;}int fc=sz+4096,got=0;struct proc_fdinfo *fds=NULL;for(int tries=0;tries<4;tries++){struct proc_fdinfo *next=realloc(fds,fc);if(!next){r.errors++;got=0;break;}fds=next;got=proc_pidinfo(pid,PROC_PIDLISTFDS,0,fds,fc);if(got<=0){r.restricted++;break;}if(got<fc)break;fc*=2;if(tries==3)r.errors++;}for(int j=0;fds && j<got/(int)sizeof(*fds);j++){if(fds[j].proc_fdtype!=PROX_FDTYPE_SOCKET)continue;struct socket_fdinfo s;if(proc_pidfdinfo(pid,fds[j].proc_fd,PROC_PIDFDSOCKETINFO,&s,sizeof(s))!=sizeof(s)){r.errors++;continue;}add(&r,pid,&s);}free(fds);}
 free(p);return r;}
*/
import "C"
import (
	"fmt"
	"unsafe"
)

type record struct {
	Proto, Family, Address string
	Port, PID              int
	Reported               bool
}

func native() ([]record, []string) {
	r := C.scan_native()
	defer C.free(unsafe.Pointer(r.rows))
	out := []record{}
	for _, v := range unsafe.Slice(r.rows, int(r.count)) {
		out = append(out, record{Proto: C.GoString(&v.proto[0]), Family: C.GoString(&v.family[0]), Address: C.GoString(&v.addr[0]), Port: int(v.port), PID: int(v.pid)})
	}
	warnings := []string{}
	if r.restricted > 0 {
		warnings = append(warnings, "Some process file descriptors were unavailable; socket owners may be hidden.")
	}
	if r.errors > 0 {
		warnings = append(warnings, fmt.Sprintf("Native scan encountered %d transient or allocation errors; results may be incomplete.", int(r.errors)))
	}
	return out, warnings
}
