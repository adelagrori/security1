import socket
import sys
import json
import argparse
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 443, 445, 1433, 3306, 3389, 8080, 8443]

def get_target_ip(target):
    """Kthen adresen IP nga emri i hostit ose kontrollon nese eshte valide"""
    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        print(f"[-] Gabim: Nuk mund te zgjidhet hosti '{target}'.")
        sys.exit(1)

def scan_port(ip, port, timeout):
    """Skanon nje porte te vetme dhe tenton te marre banner-in"""
    result = {"port": port, "status": "closed", "banner": None}
    
    try:
    
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            response = s.connect_ex((ip, port))
            
            if response == 0:
                result["status"] = "open"
                print(f"[+] Porta {port:<5} | Statusi: E HAPUR")
                
            
                try:
                    s.send(b"HEAD / HTTP/1.1\r\nHost: target\r\n\r\n")
                    banner = s.recv(1024).decode(errors="ignore").strip()
                    if banner:
                        
                        first_line = banner.split("\n")[0]
                        result["banner"] = first_line
                        print(f"    └── Banner: {first_line}")
                except Exception:
                    result["banner"] = "Nuk u mor asnje banner"
    except Exception:
        pass

    return result if result["status"] == "open" else None

def parse_ports(port_arg):
    """Perpunon argumentin e portave (p.sh. '1-100' ose 'common')."""
    if port_arg.lower() == "common":
        return COMMON_PORTS
    if "-" in port_arg:
        start, end = map(int, port_arg.split("-"))
        return list(range(start, end + 1))
    return [int(port_arg)]

def main():
    parser = argparse.ArgumentParser(description="Port Scanner & Banner Grabber i shpejte ne Python")
    parser.add_argument("-t", "--target", required=True, help="IP ose Domain i targetit (p.sh. scanme.nmap.org)")
    parser.add_argument("-p", "--ports", default="common", help="Portat per skanim: 'common', '1-1024', ose '80'")
    parser.add_argument("--threads", type=int, default=20, help="Numri i fijeve paralete (default: 20)")
    parser.add_argument("--timeout", type=float, default=1.5, help="Koha e pritjes per çdo porte ne sekonda (default: 1.5)")
    parser.add_argument("-o", "--output", help="Emri i skedarit JSON ku do te ruhen rezultatet")

    args = parser.parse_args()

    ip = get_target_ip(args.target)
    ports_to_scan = parse_ports(args.ports)

    print("=" * 60)
    print(f"Targeti      : {args.target} ({ip})")
    print(f"Portat       : {len(ports_to_scan)} porta per skanim")
    print(f"Numri Fijeve : {args.threads}")
    print(f"Koha e Nisjes: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 60)

    open_ports = []


    with ThreadPoolExecutor(max_workers=args.threads) as executor:
        futures = [executor.submit(scan_port, ip, port, args.timeout) for port in ports_to_scan]
        for future in futures:
            res = future.result()
            if res:
                open_ports.append(res)

    print("=" * 60)
    print(f"Skanimi perfundoi. U gjeten {len(open_ports)} porta te hapura.")


    if args.output:
        report = {
            "target": args.target,
            "ip": ip,
            "scan_time": str(datetime.now()),
            "open_ports": open_ports
        }
        with open(args.output, "w") as f:
            json.dump(report, f, indent=4)
        print(f"[I] Rezultatet u ruajten me sukses ne: {args.output}")

if __name__ == "__main__":
    main()