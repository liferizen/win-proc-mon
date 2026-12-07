import ctypes
from ctypes import wintypes
import socket
import struct
import sys


kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
psapi = ctypes.WinDLL("psapi", use_last_error=True)
iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)

TH32CS_SNAPPROCESS = 0x00000002
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
AF_INET = 2
TCP_TABLE_OWNER_PID_ALL = 5

TCP_STATES = {
    1: "CLOSED",
    2: "LISTEN",
    3: "SYN_SENT",
    4: "SYN_RCVD",
    5: "ESTAB",
    6: "FIN_WAIT1",
    7: "FIN_WAIT2",
    8: "CLOSE_WAIT",
    9: "CLOSING",
    10: "LAST_ACK",
    11: "TIME_WAIT",
    12: "DELETE_TCB",
}


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("PageFaultCount", wintypes.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


class MIB_TCPROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("dwState", wintypes.DWORD),
        ("dwLocalAddr", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("dwRemoteAddr", wintypes.DWORD),
        ("dwRemotePort", wintypes.DWORD),
        ("dwOwningPid", wintypes.DWORD),
    ]


def _proc_ram_mb(pid):
    h = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not h:
        return 0.0
    try:
        pmc = PROCESS_MEMORY_COUNTERS()
        pmc.cb = ctypes.sizeof(pmc)
        if psapi.GetProcessMemoryInfo(h, ctypes.byref(pmc), pmc.cb):
            return pmc.WorkingSetSize / (1024 * 1024)
        return 0.0
    finally:
        kernel32.CloseHandle(h)


def list_processes():
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap == wintypes.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    out = {}
    try:
        pe = PROCESSENTRY32W()
        pe.dwSize = ctypes.sizeof(pe)
        if not kernel32.Process32FirstW(snap, ctypes.byref(pe)):
            return out
        while True:
            pid = pe.th32ProcessID
            out[pid] = {
                "pid": pid,
                "ppid": pe.th32ParentProcessID,
                "name": pe.szExeFile,
                "threads": pe.cntThreads,
                "ram_mb": round(_proc_ram_mb(pid), 1),
            }
            if not kernel32.Process32NextW(snap, ctypes.byref(pe)):
                break
    finally:
        kernel32.CloseHandle(snap)
    return out


def _ip_str(dword):
    return socket.inet_ntoa(struct.pack("<I", dword))


def _port_num(dword):
    return socket.ntohs(dword & 0xFFFF)


def list_tcp_conns():
    size = wintypes.DWORD(0)
    iphlpapi.GetExtendedTcpTable(None, ctypes.byref(size), False, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0)
    buf = (ctypes.c_ubyte * size.value)()
    res = iphlpapi.GetExtendedTcpTable(ctypes.byref(buf), ctypes.byref(size), False, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0)
    if res != 0:
        return []

    count = ctypes.cast(buf, ctypes.POINTER(wintypes.DWORD)).contents.value
    row_ptr = ctypes.addressof(buf) + ctypes.sizeof(wintypes.DWORD)
    row_size = ctypes.sizeof(MIB_TCPROW_OWNER_PID)
    rows = []
    for i in range(count):
        row = MIB_TCPROW_OWNER_PID.from_address(row_ptr + i * row_size)
        rows.append({
            "pid": row.dwOwningPid,
            "state": TCP_STATES.get(row.dwState, str(row.dwState)),
            "laddr": _ip_str(row.dwLocalAddr),
            "lport": _port_num(row.dwLocalPort),
            "raddr": _ip_str(row.dwRemoteAddr),
            "rport": _port_num(row.dwRemotePort),
        })
    return rows


def main():
    flt = sys.argv[1].lower() if len(sys.argv) > 1 and sys.argv[1] != "--net" else ""
    procs = list_processes()

    if "--net" in sys.argv:
        conns = list_tcp_conns()
        for c in conns:
            p = procs.get(c["pid"], {})
            name = p.get("name", "?")
            if flt and flt not in name.lower():
                continue
            print(f"{c['pid']:>6} {name:<24} {c['state']:<10} {c['laddr']}:{c['lport']} -> {c['raddr']}:{c['rport']}")
        return

    top = sorted(procs.values(), key=lambda x: x["ram_mb"], reverse=True)
    for p in top[:30]:
        if flt and flt not in p["name"].lower():
            continue
        print(f"{p['pid']:>6} {p['name']:<28} {p['ram_mb']:>7.1f} MB  thr={p['threads']}")


if __name__ == "__main__":
    main()
