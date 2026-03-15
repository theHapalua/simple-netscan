# simple-netscan

A simple C-based network and port scanner.

## Features
- TCP SYN scanning (half-scan)
- Multithreaded performance
- Clean CLI output

## Build

To build the project, run:

```bash
make
```

The executable will be generated in `build/netscan`.

## Usage

Run the scanner with root privileges (required for raw sockets):

```bash
sudo ./build/netscan -t <target_ip> -p <port_range>
```

## License
MIT
