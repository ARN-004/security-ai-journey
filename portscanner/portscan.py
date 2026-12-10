import argparse
import socket
import re

# PORT_RE = re.compile(r"(\d+)-(\d+) |(\d+)")

def parse_port(p):
    '''Detect range of ports and convert str to int'''
    # match = PORT_RE.search(p)
    # if match:
    #     return match.groups()
    # return None
    if "-" in p:
        first_port, last_port = p.split("-")
        return range(int(first_port), int(last_port)+1)
    else:
        return range(int(p), int(p)+1)

def scan_ports(h, p, t):
    '''Scan each port and add return a list of open ports'''
    list_of_open_port = []
    for port in p:
        with socket.socket() as sock :
            sock.settimeout(t)
            result_port = sock.connect_ex((h, port))
            if result_port == 0:
                list_of_open_port.append(port)
       
    return list_of_open_port

def main():
    parser = argparse.ArgumentParser(description="Scan ports on a host only network to detect ports that open.")
    parser.add_argument("--host", required=True, help="The IP address of the machine you want to check.")
    parser.add_argument("--ports", default="1-1024", help="Port or port range, for example 1 to 1024")
    parser.add_argument("--timeout", default=0.5, type=float, help="The maximum time each port waits for a response, such as 0.5 seconds.")
    args = parser.parse_args()

    port_range = parse_port(args.ports)
    result = scan_ports(args.host, port_range, args.timeout)

    
    if result:
        print(f"these ports open on {args.host}:")
        for i in result:
            print(i)
    else:
        print(f"No open ports found on address {args.host}")

if __name__ == "__main__":
    main()