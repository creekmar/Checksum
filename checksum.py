"""
File: checksum.py
Purpose: Read in a txt file that contains a K12 text file for a packet. If the packet is
         IPv4, print out IPv4 stuff and calculate the IPv4 checksum. If the packet is
         TCP, print out TCP stuff and calculate the TCP checksum.
Author: Ming Creekmore mec5765@rit.edu

Sources:
- https://www.rfc-editor.org/rfc/rfc791#page-11
- https://www.rfc-editor.org/rfc/rfc9293#name-header-format
- https://youtu.be/7LniwyiH0SM?si=7D2jRFxo9Wpu13eA
- https://mycourses.rit.edu/d2l/le/content/1066871/viewContent/9836937/View (Slides TCP Master)
- https://mycourses.rit.edu/d2l/le/content/1066871/viewContent/9836916/View (Slides Ethernet Link Layer)
- https://mycourses.rit.edu/d2l/le/content/1066871/viewContent/9871530/View (Slides IP Master)
- https://www.alpharithms.com/internet-checksum-calculation-steps-044921/
- https://www.rapidtables.com/convert/number/hex-to-decimal.html
- https://www.delftstack.com/howto/python/python-hex-to-int/
- https://www.geeksforgeeks.org/file-handling-python/
"""

"Convert from Hex string to Binary string"
HEX_BIN_DICT = {'0': "0000", '1': "0001", '2': "0010", '3': "0011", '4': "0100", '5': "0101",
                '6': "0110", '7': "0111", '8': "1000", '9': "1001", 'a': "1010", 'b': "1011",
                'c': "1100", 'd': "1101", 'e': "1110", 'f': "1111"}

"Index to start the Layer 3 IPv4"
L3_start = 28

IPv4_ID = "0800"
TCP_ID = "06"


def read_file(name):
    """
    Will read a K12 file and return a list of all packets that are in the file
    :param name: the file name to read
    :return: a list of the hex representation of all the packets in the file
    """
    packets = list()
    try:
        with open(name, encoding="utf-8") as file:
            for line in file:
                if line[0:2] == "|0":
                    cleaned = ""
                    content = line.split()
                    for c in content[1]:
                        if c != '|':
                            cleaned += c
                    print("RAW Packet: " + content[1])
                    print("Cleaned Packet: " + cleaned)
                    packets.append(cleaned)
    except IOError:
        print("File " + name + " could not be read")
    return packets


def hex_to_binary(hex_string):
    """
    Changing a hex string to a binary string with padded 0s
    :param hex_string: the hex number in string format without the 0x in front
    :return: A padded binary string representation of the hex without the 0b in front
    """
    string = ""
    for c in hex_string:
        string += HEX_BIN_DICT[c]
    return string


def decode_layer2(string):
    """
    Parse through layer2 and print out information regarding it
    :param string: String the hexadecimal representation of the packet starting at layer 2
    :return: string the packet identifier to see if IPv4
    """
    print("\n**********Layer2**********")
    print("Destination: " + string[0:12])
    print("Source: " + string[12:24])
    print("Type: " + string[24:28])
    return string[24:28]


def binary_addition(one, two):
    """
    Will add two binary numbers in string format, wrapping around when there is overflow
    :param one: binary number in string format without the 0b in front
    :param two: binary number in string format without the 0b in front
    :return: The sum of the two binary numbers in string format without the 0b in front
    """
    print(one + " + " + two)
    carry = 0
    sum = ""
    # adding two 16-bit numbers
    for i in range(len(one)-1, -1, -1):
        result = int(one[i]) + int(two[i]) + carry
        if result > 1:
            carry = 1
            result -= 2
        else:
            carry = 0
        sum = str(result) + sum

    # for the wrap around
    if carry == 1:
        return binary_addition(sum, "0000000000000001")
    else:
        return sum


def ones_complement(bin_string):
    """
    Take a binary string and return the ones complement
    :param bin_string: binary number in string representation without 0b in the front
    :return: the ones complement of the binary string without the 0b in the front
    """
    f_checksum = ""
    for c in bin_string:
        if c == "0":
            f_checksum += "1"
        else:
            f_checksum += "0"
    return f_checksum


def checksum(string, length4, checksum_pos, type):
    """
    Given a hex string and the length per 4 bits (1 hex char), calculates the header checksum
    Prints each 16-bit summation as well as the resulting checksum and the full IP header
    :param string: hex string representation of the packet, where index 0 is the start, and
                   the string doesn't have 0x in the front
    :param length32: the length of the packet, where each unit measures 32 bits, represented
                     in a hex string without the 0x
    """
    print("\n******" + type + " Checksum Calculation******")
    ip_header = ""
    sum = "0000000000000000"
    for i in range(0, length4, 4):
        ip_header += string[i:i+4]
        # if at checksum, zero it out
        if i == checksum_pos:
            bin_string = "0000000000000000"
        else:
            bin_string = hex_to_binary(string[i:i + 4])
        sum = binary_addition(sum, bin_string)
    f_checksum = ones_complement(sum)
    print("\nCalculated Checksum: " + hex(int(f_checksum, 2)))
    print("\nTotal Header: " + ip_header)


def decode_IPv4(string):
    """
    Given a hex representation of a packet starting at the IPv4 header, will parse through the
    IPv4 header and print out information regarding it, along with a calculated checksum and
    the full IP header. Will return the protocol type and rest of the packet after the IPv4 header
    :param string: The packet represented as a hex string without the 0x in front, starting
                   at the IPv4 header
    :return: A tuple with the protocol in hex string format without the 0x and
             the string after the IPv4 header
    """
    header_len = string[1]
    total_length = string[4:8]
    protocol = string[18:20]
    src = string[24:32]
    dest = string[32:40]

    print("\n**********Layer3**********")
    print("Version: " + string[0])
    print("IHL: " + header_len)
    print("DSCP: " + string[2:4])
    print("Total Length: " + total_length)
    print("Frag flags: " + string[12:14])
    print("Frag Offset: " + string[14:16])
    print("Time to Live: " + string[16:18])
    print("Protocol: " + string[18:20])
    print("IP checksum: " + string[20:24])
    print("Source IP: " + src)
    print("Destination IP: " + dest)
    length4 = int(header_len, 16) * int(32/4)
    checksum(string, length4, 20, "IP")
    leftover_pck_len = int(total_length, 16)*8 - int(header_len)*32
    return src, dest, protocol, leftover_pck_len, string[length4:]


def decode_TCP(string, src, dest, leftover_len):
    """
    Given a hex representation of a packet starting at the TCP header, will parse through the
    TCP header and print out information regarding it, along with a calculated checksum and
    the full TCP header.
    :param string: the hex representation of the packet starting at TCP offset with no 0x in front
    :param src: the IP src destination represented in hex without the 0x in front
    :param dest: the IP dest destination represented in hex without the 0x in front
    :param leftover_len: The leftover length of the expected packet (TCP header + TCP payload) in bits
    """
    header_len = string[24]

    print("**********Layer4**********")
    print("Source Port: " + string[0:4])
    print("Destination Port: " + string[4:8])
    print("Seq Number: " + string[8:16])
    print("Ack Number: " + string[16:24])
    print("TCP Header Length: " + header_len)
    print("Flags: " + string[26:28])
    print("Window: " + string[28:32])
    print("Checksum: " + string[32:36])
    print("Urgent Pointer: " + string[36:40])

    # Calculating the actual length of TCP and payload
    data_len_bits = leftover_len - int(header_len, 16)*32
    header_length4 = int(header_len, 16) * int(32/4)  # the length based on 4 bits/one hex char
    tcp_len = hex(int((int(header_len, 16)*32 + data_len_bits)/8))[2:]
    # add padding to total len
    while len(tcp_len) != 4:
        tcp_len = "0" + tcp_len

    pseudo_head = src + dest + "00" + TCP_ID + tcp_len
    big_string = pseudo_head + string
    # padding out data with 0s
    while len(big_string) % 4 != 0:
        big_string += "0"

    checksum(big_string, len(pseudo_head) + header_length4 + data_len_bits//4, 32 + len(pseudo_head), "TCP")


if __name__ == "__main__":
    """
    Main method will read in from the global Filename. It will parse the file as a K12 file and for each
    packet in the K12 file, it will show the Layer2 output, IPv4 output and checksum, and TCP output and
    checksum. Will not calculate anything related to IPv4 if not a IPv4 packet or related to TCP if not 
    a TCP packet
    """
    filename = input("Please enter a K12 file to read")
    packets = read_file(filename)
    for pck in packets:
        type = decode_layer2(pck)
        if type == IPv4_ID:
            src, dest, protocol, leftover_len, TCP_start = decode_IPv4(pck[L3_start:])
            if protocol == TCP_ID:
                decode_TCP(TCP_start, src, dest, leftover_len)
            else:
                print("This is not a TCP packet")
        else:
            print("This is not a IPv4 packet")
    if len(packets) == 0:
        print("No packets to parse :(")


