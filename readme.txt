монитор процессов и tcp соединений на голом winapi через ctypes (без psutil).
дергает CreateToolhelp32Snapshot, GetProcessMemoryInfo и GetExtendedTcpTable из системных dll.

топ по памяти:
python mon.py
фильтр по имени:
python mon.py chrome
живые tcp коннекты процессов:
python mon.py --net
python mon.py chrome --net
