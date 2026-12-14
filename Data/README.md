## wireshark commands
`storage channel: sudo tcpdump -i lo -w storage.pcap tcp port 8099`<br>
`Timing channel: sudo tcpdump -i lo -w timing.pcap udp port 35000`

## extracting data
`tshark -r timing.pcap -T fields -e frame.time_delta_displayed > timing_data.txt`<br>
`tshark -r storage.pcap -Y http.cookie -T fields -e http.cookie > storage_data.txt`
