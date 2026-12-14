import argparse
import socket
import sys

def port_validation(port):
    try:
        port = int(port)
    except ValueError:
        return 1
    if port in range(1,65536):
        return 2
    else:
        return 0

def parse_ports(p):
    '''Detect range of ports and convert str to int'''
    set_of_ports = set()
    list_of_port = p.split(",")
    for port in list_of_port:
        if "-" in port:
            first_port, last_port = port.split("-")
            result_first = port_validation(first_port)
            result_last = port_validation(last_port)
            if result_first==0 or result_last==0:
                raise argparse.ArgumentTypeError("The port value is not in valid range(1-65535)")
            
            elif result_first==1 or result_last==1:
                raise argparse.ArgumentTypeError("Please enter the port argument value as a number.")
            
            else:
                if int(first_port) > int(last_port):
                    raise argparse.ArgumentTypeError("The start and end values of the interval are not correct.")
                
                else:
                    set_of_ports.update(range(int(first_port), int(last_port)+1))

        else:
            result = port_validation(port)
            if result == 0:
                raise argparse.ArgumentTypeError("The port value is not in valid range(1-65535)")
            
            elif result == 1:
                raise argparse.ArgumentTypeError("Please enter the port argument value as a number.")
            
            else:
                set_of_ports.add(int(port))

    return sorted(set_of_ports)

def scan_ports(host, ports, timeout):
    '''Scan each port and return a list of open ports'''
    dict_of_type_of_port = {"open": [], "filtered": [], "closed": []}
    for port in ports:
        with socket.socket() as sock :
            try:
                sock.settimeout(timeout)
                result_port = sock.connect_ex((host, port))
                

            except socket.gaierror:
                print("The hostname is not valid")
                sys.exit(1)

            except (socket.timeout, TimeoutError):
                dict_of_type_of_port["filtered"].append(port)

            else:
                if result_port == 0:
                    try:
                        name_port = socket.getservbyport(port, "tcp")
                    except OSError:
                        name_port = "unknown"
                    dict_of_type_of_port["open"].append((port, name_port))
                elif result_port == 111:
                    dict_of_type_of_port["closed"].append(port)
                elif result_port == 11:
                    dict_of_type_of_port["filtered"].append(port)
    
    return dict_of_type_of_port


def main():
    parser = argparse.ArgumentParser(description="Scan ports on a host only network to detect ports that open.")
    parser.add_argument("--host", required=True, help="The IP address of the machine you want to check.")
    parser.add_argument("--ports", default="1-1024", type=parse_ports, help="Port or port range, for example 1 to 1024")
    parser.add_argument("--timeout", default=0.5, type=float, help="The maximum time each port waits for a response, such as 0.5 seconds.")
    args = parser.parse_args()

    port_range = args.ports
    result = scan_ports(args.host, port_range, args.timeout)

    print(f"these ports open on {args.host}: {result['open']}")
    print(f"these ports closed on {args.host}: {result['closed']}")
    print(f"these ports filtered by firewall on {args.host}: {result['filtered']}")

if __name__ == "__main__":
    main()