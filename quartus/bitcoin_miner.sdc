# Timing constraints for Bitcoin Miner Demo — 50 MHz

create_clock -name CLOCK -period 20.0 [get_ports CLOCK]

# Relax I/O timing (UART is async, no I/O timing required)
set_false_path -from [get_ports RESET]
set_false_path -from [get_ports RXD]
set_false_path -to   [get_ports TXD]
set_false_path -to   [get_ports LED*]
