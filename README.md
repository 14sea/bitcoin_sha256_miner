# Bitcoin SHA-256d Miner (AX301 / Cyclone IV)

FPGA implementation of a Bitcoin SHA256d miner for 80-byte block headers.

## Hardware Target

- Board: Heijin AX301
- FPGA: Altera Cyclone IV EP4CE6F17C8
- Programmer: USB-Blaster

## Project Layout

- `rtl/`: SHA-256 core, miner engine, UART, top module
- `quartus/`: Quartus project (`.qpf/.qsf/.sdc`)
- `host/`: Python host utility (`host_miner.py`)
- `sim/`: simulation testbenches

## Prerequisites

- Quartus Prime Lite
- Python 3 + `pyserial`
- `openFPGALoader`

## Build Bitstream

```bash
cd quartus
quartus_sh --flow compile bitcoin_miner
quartus_cpf -c -o bitstream_compression=off bitcoin_miner.sof ../bitcoin_miner.rbf
```

## Program FPGA

```bash
cd ..
openFPGALoader -c usb-blaster bitcoin_miner.rbf
```

## Run Host Verification

```bash
cd host
python3 host_miner.py --genesis --verify --port /dev/ttyUSB0
```

## UART Protocol (Current Host Script)

- Sync: `0xAA 0x55`
- `CMD 0x01`: hash one 80-byte header
- `CMD 0x02`: scan nonce range and return best hash

## Notes

- Keep generated Quartus outputs and reports out of git (see `.gitignore`).
## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
