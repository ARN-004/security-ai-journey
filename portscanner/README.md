# Port Scanner
A small python tool that checks ports on an IP address in a host-only network 
and reports open ports as a tuple of port number with port name. If the tool
can't find the name of port then it reports as a unknown port.

## Legal notice
```warning
Only use on systems you own or have permission to use.
```

## Requirements
`Python 3` (standard library only) and `pytest` for tests.

## Usage
```bash
python3 portscan.py --host <ip_address> --ports <range(1-65535)> --timeout <float number>
```

## Example output
I created a host-only network between ubuntu and kali linux in virtual machine and then run the tool 
but it reports that there isn't any open port:
```text
```

As result, I open some ports manually and then run the tool again and it reports open ports as:
```text
```

## How it works
The tool uses three argument that a user enters as inputs or as default . 
Then it parses ports input and detects ports and converts to int and saves as a set.
Also it checks and validates ports input that it has the corrent format.
Then it checks each port status by `connect_ex` and classifies between `open`, `filtered`, `closed`
and saves as a dictionary that each value of keys is a tuple as port number and port name.
If the tool can't find the port name, it reprts as `unknown` port.
At least, it reports three groups in output.

## Lab: testing on a real SSH log

## Limitations

## Tests
```bash
pip install pytest
pytest test/test_portscan.py
```