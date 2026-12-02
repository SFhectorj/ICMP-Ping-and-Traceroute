# #################################################################################################################### #
# Imports                                                                                                              #
#                                                                                                                      #
#                                                                                                                      #
#                                                                                                                      #
#                                                                                                                      #
# #################################################################################################################### #
import os
from socket import *
import struct
import time
import select


# #################################################################################################################### #
# Class IcmpHelperLibrary                                                                                              #
#                                                                                                                      #
#                                                                                                                      #
#                                                                                                                      #
#                                                                                                                      #
#                                                                                                                      #
#                                                                                                                      #
#                                                                                                                      #
#                                                                                                                      #
#                                                                                                                      #
#                                                                                                                      #
#                                                                                                                      #
#                                                                                                                      #
#                                                                                                                      #
#                                                                                                                      #
# #################################################################################################################### #
class IcmpHelperLibrary:
    # ################################################################################################################ #
    # Class IcmpPacket                                                                                                 #
    #                                                                                                                  #
    # References:                                                                                                      #
    # https://www.iana.org/assignments/icmp-parameters/icmp-parameters.xhtml                                           #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    # ################################################################################################################ #
    class IcmpPacket:
        # ############################################################################################################ #
        # IcmpPacket Class Scope Variables                                                                             #
        #                                                                                                              #
        #                                                                                                              #
        #                                                                                                              #
        #                                                                                                              #
        # ############################################################################################################ #
        __icmpTarget = ""               # Remote Host
        __destinationIpAddress = ""     # Remote Host IP Address
        __header = b''                  # Header after byte packing
        __data = b''                    # Data after encoding
        __dataRaw = ""                  # Raw string data before encoding
        __icmpType = 0                  # Valid values are 0-255 (unsigned int, 8 bits)
        __icmpCode = 0                  # Valid values are 0-255 (unsigned int, 8 bits)
        __packetChecksum = 0            # Valid values are 0-65535 (unsigned short, 16 bits)
        __packetIdentifier = 0          # Valid values are 0-65535 (unsigned short, 16 bits)
        __packetSequenceNumber = 0      # Valid values are 0-65535 (unsigned short, 16 bits)
        __ipTimeout = 3
        __ttl = 255                     # Time to live

        __DEBUG_IcmpPacket = False      # Allows for debug output

        # ############################################################################################################ #
        # IcmpPacket Class Getters                                                                                     #
        #                                                                                                              #
        #                                                                                                              #
        #                                                                                                              #
        #                                                                                                              #
        # ############################################################################################################ #
        def getIcmpTarget(self):
            return self.__icmpTarget

        def getDataRaw(self):
            return self.__dataRaw

        def getIcmpType(self):
            return self.__icmpType

        def getIcmpCode(self):
            return self.__icmpCode

        def getPacketChecksum(self):
            return self.__packetChecksum

        def getPacketIdentifier(self):
            return self.__packetIdentifier

        def getPacketSequenceNumber(self):
            return self.__packetSequenceNumber

        def getTtl(self):
            return self.__ttl

        # ############################################################################################################ #
        # IcmpPacket Class Setters                                                                                     #
        #                                                                                                              #
        #                                                                                                              #
        #                                                                                                              #
        #                                                                                                              #
        # ############################################################################################################ #
        def setIcmpTarget(self, icmpTarget):
            self.__icmpTarget = icmpTarget

            # Only attempt to get destination address if it is not whitespace
            if len(self.__icmpTarget.strip()) > 0:
                self.__destinationIpAddress = gethostbyname(self.__icmpTarget.strip())

        def setIcmpType(self, icmpType):
            self.__icmpType = icmpType

        def setIcmpCode(self, icmpCode):
            self.__icmpCode = icmpCode

        def setPacketChecksum(self, packetChecksum):
            self.__packetChecksum = packetChecksum

        def setPacketIdentifier(self, packetIdentifier):
            self.__packetIdentifier = packetIdentifier

        def setPacketSequenceNumber(self, sequenceNumber):
            self.__packetSequenceNumber = sequenceNumber

        def setTtl(self, ttl):
            self.__ttl = ttl

        # ############################################################################################################ #
        # IcmpPacket Class Private Functions                                                                           #
        #                                                                                                              #
        #                                                                                                              #
        #                                                                                                              #
        #                                                                                                              #
        # ############################################################################################################ #
        def __recalculateChecksum(self):
            print("calculateChecksum Started...") if self.__DEBUG_IcmpPacket else 0
            packetAsByteData = b''.join([self.__header, self.__data])
            checksum = 0

            # This checksum function will work with pairs of values with two separate 16 bit segments. Any remaining
            # 16 bit segment will be handled on the upper end of the 32 bit segment.
            countTo = (len(packetAsByteData) // 2) * 2

            # Calculate checksum for all paired segments
            print(f'{"Count":10} {"Value":10} {"Sum":10}') if self.__DEBUG_IcmpPacket else 0
            count = 0
            while count < countTo:
                thisVal = packetAsByteData[count + 1] * 256 + packetAsByteData[count]
                checksum = checksum + thisVal
                checksum = checksum & 0xffffffff        # Capture 16 bit checksum as 32 bit value
                print(f'{count:10} {hex(thisVal):10} {hex(checksum):10}') if self.__DEBUG_IcmpPacket else 0
                count = count + 2

            # Calculate checksum for remaining segment (if there are any)
            if countTo < len(packetAsByteData):
                thisVal = packetAsByteData[len(packetAsByteData) - 1]
                checksum = checksum + thisVal
                checksum = checksum & 0xffffffff        # Capture as 32 bit value
                print(count, "\t", hex(thisVal), "\t", hex(checksum)) if self.__DEBUG_IcmpPacket else 0

            # Add 1's Complement Rotation to original checksum
            checksum = (checksum >> 16) + (checksum & 0xffff)   # Rotate and add to base 16 bits
            checksum = (checksum >> 16) + checksum              # Rotate and add

            answer = ~checksum                  # Invert bits
            answer = answer & 0xffff            # Trim to 16 bit value
            answer = answer >> 8 | (answer << 8 & 0xff00)
            print("Checksum: ", hex(answer)) if self.__DEBUG_IcmpPacket else 0

            self.setPacketChecksum(answer)

        def __packHeader(self):
            # The following header is based on http://www.networksorcery.com/enp/protocol/icmp/msg8.htm
            # Type = 8 bits
            # Code = 8 bits
            # ICMP Header Checksum = 16 bits
            # Identifier = 16 bits
            # Sequence Number = 16 bits
            self.__header = struct.pack("!BBHHH",
                                   self.getIcmpType(),              #  8 bits / 1 byte  / Format code B
                                   self.getIcmpCode(),              #  8 bits / 1 byte  / Format code B
                                   self.getPacketChecksum(),        # 16 bits / 2 bytes / Format code H
                                   self.getPacketIdentifier(),      # 16 bits / 2 bytes / Format code H
                                   self.getPacketSequenceNumber()   # 16 bits / 2 bytes / Format code H
                                   )

        def __encodeData(self):
            data_time = struct.pack("d", time.time())               # Used to track overall round trip time
                                                                    # time.time() creates a 64 bit value of 8 bytes
            dataRawEncoded = self.getDataRaw().encode("utf-8")

            self.__data = data_time + dataRawEncoded

        def __packAndRecalculateChecksum(self):
            # Checksum is calculated with the following sequence to confirm data in up to date
            self.__packHeader()                 # packHeader() and encodeData() transfer data to their respective bit
                                                # locations, otherwise, the bit sequences are empty or incorrect.
            self.__encodeData()
            self.__recalculateChecksum()        # Result will set new checksum value
            self.__packHeader()                 # Header is rebuilt to include new checksum value

        def __validateIcmpReplyPacketWithOriginalPingData(self, icmpReplyPacket):
            # Hint: Work through comparing each value and identify if this is a valid response.
            identifierMatches = (self.getPacketIdentifier() == icmpReplyPacket.getIcmpIdentifier())
            sequenceMatches = (self.getPacketSequenceNumber() == icmpReplyPacket.getIcmpSequenceNumber())
            dataMatches = (self.getDataRaw().encode("utf-8") == icmpReplyPacket.getIcmpData())
            expectedChecksum = icmpReplyPacket.calculateIcmpChecksum()
            actualChecksum = icmpReplyPacket.getIcmpHeaderChecksum()
            checksumMatches = expectedChecksum == actualChecksum

            icmpReplyPacket.setIcmpIdentifier_isValid(identifierMatches)
            icmpReplyPacket.setIcmpSequenceNumber_isValid(sequenceMatches)
            icmpReplyPacket.setIcmpData_isValid(dataMatches)
            icmpReplyPacket.setIsValidResponse(identifierMatches and sequenceMatches and dataMatches and checksumMatches)
            icmpReplyPacket.setIcmpHeaderChecksum_isValid(checksumMatches)

            # if self.__DEBUG_IcmpPacket:
            if self.__DEBUG_IcmpPacket or not icmpReplyPacket.isValidResponse():
                print(
                    f"Identifier: expected={self.getPacketIdentifier()}, "
                    f"actual={icmpReplyPacket.getIcmpIdentifier()}, "
                    f"result={'MATCH' if identifierMatches else 'MISMATCH'}"
                )

                print(
                    f"Sequence number: expected={self.getPacketSequenceNumber()}, "
                    f"actual={icmpReplyPacket.getIcmpSequenceNumber()}, "
                    f"result={'MATCH' if sequenceMatches else 'MISMATCH'}"
                )

                print(
                    f"Data: expected={self.getDataRaw()!r}, "
                    f"actual={icmpReplyPacket.getIcmpData()!r}, "
                    f"result={'MATCH' if dataMatches else 'MISMATCH'}"
                )

                print(
                    f"Checksum: expected={expectedChecksum:#06x}, "
                    f"actual={actualChecksum:#06x}, "
                    f"result={'MATCH' if checksumMatches else 'MISMATCH'}"
                )

        def __icmpErrorMatchesRequest(self, recvPacket, icmpOffset):
            originalIpStart = icmpOffset + 8

            if len(recvPacket) < originalIpStart + 20:
                return False

            if recvPacket[originalIpStart] >> 4 != 4:
                return False

            originalIpLength = (recvPacket[originalIpStart] & 0x0F) * 4

            if originalIpLength < 20:
                return False

            originalIcmpStart = originalIpStart + originalIpLength

            if len(recvPacket) < originalIcmpStart + 8:
                return False

            if recvPacket[originalIpStart + 9] != IPPROTO_ICMP:
                return False

            originalType, originalCode, _, identifier, sequence = struct.unpack(
                "!BBHHH",
                recvPacket[originalIcmpStart:originalIcmpStart + 8]
            )

            return (
                originalType == 8
                and originalCode == 0
                and identifier == self.getPacketIdentifier()
                and sequence == self.getPacketSequenceNumber()
            )

        # ############################################################################################################ #
        # IcmpPacket Class Public Functions                                                                            #
        #                                                                                                              #
        #                                                                                                              #
        #                                                                                                              #
        #                                                                                                              #
        # ############################################################################################################ #
        def buildPacket_echoRequest(self, packetIdentifier, packetSequenceNumber):
            self.setIcmpType(8)
            self.setIcmpCode(0)
            self.setPacketIdentifier(packetIdentifier)
            self.setPacketSequenceNumber(packetSequenceNumber)
            self.__dataRaw = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
            self.__packAndRecalculateChecksum()

        def getIcmpDescription(self, icmpType, icmpCode):
            descriptions = {
                (0, 0): "Echo Reply",
                (3, 0): "Destination Network Unreachable",
                (3, 1): "Destination Host Unreachable",
                (3, 2): "Destination Protocol Unreachable",
                (3, 3): "Destination Port Unreachable",
                (3, 4): "Fragmentation Needed",
                (3, 6): "Destination Network Unknown",
                (3, 7): "Destination Host Unknown",
                (3, 9): "Destination Network Administratively Prohibited",
                (3, 10): "Destination Host Administratively Prohibited",
                (3, 13): "Communication Administratively Prohibited",
                (11, 0): "Time to Live Exceeded in Transit",
                (11, 1): "Fragment Reassembly Time Exceeded"
            }

            return descriptions.get(
                (icmpType, icmpCode),
                f"Unknown ICMP Type {icmpType}, Code {icmpCode}"
            )

        def sendEchoRequest(self):
            if len(self.__icmpTarget.strip()) <= 0 | len(self.__destinationIpAddress.strip()) <= 0:
                self.setIcmpTarget("127.0.0.1")

            print("Pinging (" + self.__icmpTarget + ") " + self.__destinationIpAddress)

            mySocket = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP)
            mySocket.settimeout(self.__ipTimeout)
            mySocket.bind(("", 0))
            mySocket.setsockopt(IPPROTO_IP, IP_TTL, struct.pack('I', self.getTtl()))  # Unsigned int - 4 bytes
            try:
                mySocket.sendto(b''.join([self.__header, self.__data]), (self.__destinationIpAddress, 0))
                pingStartTime = time.time()
                deadline = time.monotonic() + self.__ipTimeout

                while True:
                    timeLeft = deadline - time.monotonic()

                    if timeLeft <= 0:
                        print("  *    Request timed out.")
                        return None

                    whatReady = select.select([mySocket], [], [], timeLeft)

                    if not whatReady[0]:
                        print("  *    Request timed out.")
                        return None

                    recvPacket, addr = mySocket.recvfrom(65535)
                    timeReceived = time.time()

                    if len(recvPacket) < 8:
                        continue

                    if recvPacket[0] >> 4 == 4:
                        icmpOffset = (recvPacket[0] & 0x0F) * 4

                        if icmpOffset < 20:
                            continue
                    else:
                        icmpOffset = 0

                    if len(recvPacket) < icmpOffset + 8:
                        continue

                    icmpType, icmpCode = recvPacket[icmpOffset:icmpOffset + 2]  # Reads exactly 2 bytes starting where ICMP begins
                    description = self.getIcmpDescription(icmpType, icmpCode)

                    # if icmpType == 11:                          # Time Exceeded
                    #     print("  TTL=%d    RTT=%.0f ms    Type=%d    Code=%d    %s" %
                    #             (
                    #                 self.getTtl(),
                    #                 (timeReceived - pingStartTime) * 1000,
                    #                 icmpType,
                    #                 icmpCode,
                    #                 addr[0]
                    #             )
                    #           )

                    # elif icmpType == 3:                         # Destination Unreachable
                    #     print("  TTL=%d    RTT=%.0f ms    Type=%d    Code=%d    %s" %
                    #               (
                    #                   self.getTtl(),
                    #                   (timeReceived - pingStartTime) * 1000,
                    #                   icmpType,
                    #                   icmpCode,
                    #                   addr[0]
                    #               )
                    #           )

                    # Combines the branches above into one.
                    if icmpType in (11, 3):
                        if not self.__icmpErrorMatchesRequest(recvPacket, icmpOffset):
                            continue  # Ignore this packet and wait for the next one
                        print(
                            f"  TTL={self.getTtl()}    "
                            f"RTT={(timeReceived - pingStartTime) * 1000:.2f} ms    "
                            f"Type={icmpType}    Code={icmpCode}    "
                            f"({description})    {addr[0]}"
                        )
                        return {
                            "valid": False,
                            "rtt_ms": (timeReceived - pingStartTime) * 1000,
                            "icmp_type": icmpType,
                            "icmp_code": icmpCode,
                            "address": addr[0]
                        }

                    elif icmpType == 0:                         # Echo Reply
                        if len(recvPacket) < icmpOffset + 16:
                            continue

                        if icmpCode != 0 or addr[0] != self.__destinationIpAddress:
                            continue

                        icmpReplyPacket = IcmpHelperLibrary.IcmpPacket_EchoReply(recvPacket)
                        self.__validateIcmpReplyPacketWithOriginalPingData(icmpReplyPacket)
                        icmpReplyPacket.printResultToConsole(self.getTtl(), timeReceived, addr)

                        if not icmpReplyPacket.isValidResponse():
                            continue  # Ignore this packet and wait for the next one

                        # Returns a dict with a collection of values describing the response.
                        return {
                            "valid": icmpReplyPacket.isValidResponse(),
                            "rtt_ms": (timeReceived - icmpReplyPacket.getDateTimeSent()) * 1000,
                            "icmp_type": icmpType,
                            "icmp_code": icmpCode,
                            "address": addr[0]
                        }

                    else:
                        print("error")
            except timeout:
                print("  *        *        *        *        *    Request timed out (By Exception).")
            finally:
                mySocket.close()

        def printIcmpPacketHeader_hex(self):
            print("Header Size: ", len(self.__header))
            for i in range(len(self.__header)):
                print("i=", i, " --> ", self.__header[i:i+1].hex())

        def printIcmpPacketData_hex(self):
            print("Data Size: ", len(self.__data))
            for i in range(len(self.__data)):
                print("i=", i, " --> ", self.__data[i:i + 1].hex())

        def printIcmpPacket_hex(self):
            print("Printing packet in hex...")
            self.printIcmpPacketHeader_hex()
            self.printIcmpPacketData_hex()

    # ################################################################################################################ #
    # Class IcmpPacket_EchoReply                                                                                       #
    #                                                                                                                  #
    # References:                                                                                                      #
    # http://www.networksorcery.com/enp/protocol/icmp/msg0.htm                                                         #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    # ################################################################################################################ #
    class IcmpPacket_EchoReply:
        # ############################################################################################################ #
        # IcmpPacket_EchoReply Class Scope Variables                                                                   #
        #                                                                                                              #
        #                                                                                                              #
        #                                                                                                              #
        #                                                                                                              #
        # ############################################################################################################ #
        __recvPacket = b''
        __isValidResponse = False

        # ############################################################################################################ #
        # IcmpPacket_EchoReply Constructors                                                                            #
        #                                                                                                              #
        #                                                                                                              #
        #                                                                                                              #
        #                                                                                                              #
        # ############################################################################################################ #
        def __init__(self, recvPacket):
            self.__recvPacket = recvPacket
            # Start with flags set to false because we have not checked yet.
            self.__isValidResponse = False
            self.__icmpIdentifier_isValid = False
            self.__icmpSequenceNumber_isValid = False
            self.__icmpData_isValid = False
            self.__icmpHeaderChecksum_isValid = False

        # ############################################################################################################ #
        # IcmpPacket_EchoReply Getters                                                                                 #
        #                                                                                                              #
        #                                                                                                              #
        #                                                                                                              #
        #                                                                                                              #
        # ############################################################################################################ #
        def getIcmpType(self):
            # Method 1
            # bytes = struct.calcsize("B")        # Format code B is 1 byte
            # return struct.unpack("!B", self.__recvPacket[20:20 + bytes])[0]

            # Method 2
            # return self.__unpackByFormatAndPosition("B", 20)

            return self.__unpackByFormatAndPosition("B", self.getIcmpHeaderOffset())

        def getIcmpCode(self):
            # Method 1
            # bytes = struct.calcsize("B")        # Format code B is 1 byte
            # return struct.unpack("!B", self.__recvPacket[21:21 + bytes])[0]

            # Method 2
            # return self.__unpackByFormatAndPosition("B", 21)

            return self.__unpackByFormatAndPosition("B", self.getIcmpHeaderOffset() + 1)

        def getIcmpHeaderChecksum(self):
            # Method 1
            # bytes = struct.calcsize("H")        # Format code H is 2 bytes
            # return struct.unpack("!H", self.__recvPacket[22:22 + bytes])[0]

            # Method 2
            # return self.__unpackByFormatAndPosition("H", 22)

            return self.__unpackByFormatAndPosition("H", self.getIcmpHeaderOffset() + 2)

        def getIcmpIdentifier(self):
            # Method 1
            # bytes = struct.calcsize("H")        # Format code H is 2 bytes
            # return struct.unpack("!H", self.__recvPacket[24:24 + bytes])[0]

            # Method 2
            #return self.__unpackByFormatAndPosition("H", 24)

            return self.__unpackByFormatAndPosition("H", self.getIcmpHeaderOffset() + 4)

        def getIcmpSequenceNumber(self):
            # Method 1
            # bytes = struct.calcsize("H")        # Format code H is 2 bytes
            # return struct.unpack("!H", self.__recvPacket[26:26 + bytes])[0]

            # Method 2
            # return self.__unpackByFormatAndPosition("H", 26)

            return self.__unpackByFormatAndPosition("H", self.getIcmpHeaderOffset() + 6)

        def getDateTimeSent(self):
            # # This accounts for bytes 28 through 35 = 64 bits
            # return self.__unpackByFormatAndPosition("d", 28)   # Used to track overall round trip time
            #                                                    # time.time() creates a 64 bit value of 8 bytes

            # "d" reads timestamp as a floating point num
            # Use same format as starter struct.pack("d", time.time())
            startPosition = self.getIcmpHeaderOffset() + 8
            return struct.unpack("d", self.__recvPacket[startPosition:startPosition + 8])[0]

        def getIcmpData(self):
            # # This accounts for bytes 36 to the end of the packet.
            # return self.__recvPacket[36:].decode('utf-8')

            startPosition = self.getIcmpHeaderOffset() + 16
            return self.__recvPacket[startPosition:]

        def isValidResponse(self):
            return self.__isValidResponse

        def getIcmpIdentifier_isValid(self):
            return self.__icmpIdentifier_isValid

        def getIcmpSequenceNumber_isValid(self):
            return self.__icmpSequenceNumber_isValid

        def getIcmpData_isValid(self):
            return self.__icmpData_isValid

        def getIcmpHeaderChecksum_isValid(self):
            return self.__icmpHeaderChecksum_isValid

        def getIcmpHeaderOffset(self):
            if self.__recvPacket[0] >> 4 == 4:  # IPv4
                return (self.__recvPacket[0] & 0x0F) * 4
            return 0

        # ############################################################################################################ #
        # IcmpPacket_EchoReply Setters                                                                                 #
        #                                                                                                              #
        #                                                                                                              #
        #                                                                                                              #
        #                                                                                                              #
        # ############################################################################################################ #
        def setIsValidResponse(self, booleanValue):
            self.__isValidResponse = booleanValue

        def setIcmpIdentifier_isValid(self, booleanValue):
            self.__icmpIdentifier_isValid = booleanValue

        def setIcmpSequenceNumber_isValid(self, booleanValue):
            self.__icmpSequenceNumber_isValid = booleanValue

        def setIcmpData_isValid(self, booleanValue):
            self.__icmpData_isValid = booleanValue

        def setIcmpHeaderChecksum_isValid(self, booleanValue):
            self.__icmpHeaderChecksum_isValid = booleanValue

        # ############################################################################################################ #
        # IcmpPacket_EchoReply Private Functions                                                                       #
        #                                                                                                              #
        #                                                                                                              #
        #                                                                                                              #
        #                                                                                                              #
        # ############################################################################################################ #
        def __unpackByFormatAndPosition(self, formatCode, basePosition):
            numberOfbytes = struct.calcsize(formatCode)
            return struct.unpack("!" + formatCode, self.__recvPacket[basePosition:basePosition + numberOfbytes])[0]

        # ############################################################################################################ #
        # IcmpPacket_EchoReply Public Functions                                                                        #
        #                                                                                                              #
        #                                                                                                              #
        #                                                                                                              #
        #                                                                                                              #
        # ############################################################################################################ #
        def printResultToConsole(self, ttl, timeReceived, addr):
            # bytes = struct.calcsize("d")
            # timeSent = struct.unpack("d", self.__recvPacket[28:28 + bytes])[0]

            # Makes RTT calcultion use the updated timestamp getter
            # No longer assumes timestamp is at byte 28
            timeSent = self.getDateTimeSent()
            print("  TTL=%d    RTT=%.0f ms    Type=%d    Code=%d        Identifier=%d    Sequence Number=%d    %s    Valid=%s" %
                  (
                      ttl,
                      (timeReceived - timeSent) * 1000,
                      self.getIcmpType(),
                      self.getIcmpCode(),
                      self.getIcmpIdentifier(),
                      self.getIcmpSequenceNumber(),
                      addr[0],
                      self.isValidResponse()
                  )
                 )
            if not self.isValidResponse():
                if not self.getIcmpIdentifier_isValid():
                    print("    Validation failed: identifier does not match the request.")
                if not self.getIcmpSequenceNumber_isValid():
                    print("    Validation failed: sequence number does not match the request.")
                if not self.getIcmpData_isValid():
                    print("    Validation failed: raw data does not match the request.")
                if not self.getIcmpHeaderChecksum_isValid():
                    print("    Validation failed: checksum does not match the calculated value.")

        def calculateIcmpChecksum(self):
            '''
            This function calculates the checksum of the ICMP packet.
            It extracts the ICMP portion of the packet, sets the checksum field to zero,
            and then calculates the checksum over the entire ICMP packet.
            '''
            # # Extract the ICMP portion of the packet
            # packet = self.__recvPacket

            # # Determine the offset of the ICMP header based on the IP version
            # if packet[0] >> 4 == 4: # IPv4
            #     icmpOffset = (packet[0] & 0x0F) * 4
            # else:
            #     icmpOffset = 0

            # # Create a mutable bytearray from the ICMP portion of the packet
            # icmpData = bytearray(packet[icmpOffset:])

            # Making logic reusable
            # Behaves the same as the above commented out code, but now accessable to other methods.
            icmpOffset = self.getIcmpHeaderOffset()
            icmpData = bytearray(self.__recvPacket[icmpOffset:])

            # Set the checksum field to zero before calculation because the checksum is calculated over the entire ICMP packet, including the checksum field itself. 
            # Setting it to zero ensures it doesnt include the previous checksum value in the calculation, which would result in an incorrect checksum.
            icmpData[2:4] = b"\x00\x00"

            # Calculate the checksum
            if len(icmpData) % 2 != 0:
                icmpData.append(0)

            checksum = 0

            # Add each 16-bit segment to the checksum
            for position in range(0, len(icmpData), 2):
                checksum += (icmpData[position] << 8) + icmpData[position + 1]

            # Add the carry bits to the lower 16 bits
            while checksum >> 16:
                checksum = (checksum & 0xFFFF) + (checksum >> 16)

            return (~checksum) & 0xFFFF # Return the one's complement of the checksum, masked to 16 bits

    # ################################################################################################################ #
    # Class IcmpHelperLibrary                                                                                          #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    # ################################################################################################################ #

    # ################################################################################################################ #
    # IcmpHelperLibrary Class Scope Variables                                                                          #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    # ################################################################################################################ #
    __DEBUG_IcmpHelperLibrary = False                  # Allows for debug output

    # ################################################################################################################ #
    # IcmpHelperLibrary Private Functions                                                                              #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    # ################################################################################################################ #
    def __sendIcmpEchoRequest(self, host):
        print("sendIcmpEchoRequest Started...") if self.__DEBUG_IcmpHelperLibrary else 0

        packetsTransmitted = 0  # Tracks request sent
        validRtts = []      # Empty list to hold Rtts from replies that pass validation

        for i in range(4):
            # Build packet
            icmpPacket = IcmpHelperLibrary.IcmpPacket()

            randomIdentifier = (os.getpid() & 0xffff)      # Get as 16 bit number - Limit based on ICMP header standards
                                                           # Some PIDs are larger than 16 bit

            packetIdentifier = randomIdentifier
            packetSequenceNumber = i

            icmpPacket.buildPacket_echoRequest(packetIdentifier, packetSequenceNumber)  # Build ICMP for IP payload
            # # Temporary Test: change the expected sequence after packing the request
            # if i == 0:
            #     icmpPacket.setPacketSequenceNumber(packetSequenceNumber + 1)  # This will cause a mismatch for testing purposes

            icmpPacket.setIcmpTarget(host)
            # icmpPacket.sendEchoRequest()     # Build IP
            result = icmpPacket.sendEchoRequest()  # Build IP and send ICMP Echo Request
            packetsTransmitted += 1

            if result is not None and result ["valid"]:
                validRtts.append(result["rtt_ms"])

            icmpPacket.printIcmpPacketHeader_hex() if self.__DEBUG_IcmpHelperLibrary else 0
            icmpPacket.printIcmpPacket_hex() if self.__DEBUG_IcmpHelperLibrary else 0

        packetsReceived = len(validRtts)
        packetLoss = (
            (packetsTransmitted - packetsReceived) / packetsTransmitted) * 100

        print(f"\n--- {host} ping statistics ---")
        print(
            f"{packetsTransmitted} packets transmitted, "
            f"{packetsReceived} valid Echo Replies received"
        )
        print(f"Packet loss: {packetLoss:.1f}%")

        if validRtts:
            print(f"Minimum RTT: {min(validRtts):.2f} ms")
            print(f"Maximum RTT: {max(validRtts):.2f} ms")
            print(f"Average RTT: {sum(validRtts) / packetsReceived:.2f} ms")
        else:
            print("RTT statistics unavailable: no valid Echo Replies received.")     

    def __sendIcmpTraceRoute(self, host):
        print("sendIcmpTraceRoute Started...") if self.__DEBUG_IcmpHelperLibrary else 0
        maxHops = 30
        destinationIp = gethostbyname(host)
        packetIdentifier = os.getpid() & 0xFFFF

        print(
            f"Traceroute to {host} ({destinationIp}), "
            f"{maxHops} hops maximum"
        )

        for ttl in range(1, maxHops + 1):
            icmpPacket = IcmpHelperLibrary.IcmpPacket()

            icmpPacket.buildPacket_echoRequest(packetIdentifier, ttl)
            icmpPacket.setIcmpTarget(destinationIp)
            icmpPacket.setTtl(ttl)

            print(f"Hop {ttl}:")
            result = icmpPacket.sendEchoRequest()

            if result is None:
                continue

            if (
                result["icmp_type"] == 0
                and result["icmp_code"] == 0
                and result["valid"]
                and result["address"] == destinationIp
            ):
                print(f"Destination reached in {ttl} hops.")
                return

            if result["icmp_type"] == 3:
                print("Trace stopped: destination unreachable.")
                return
        print(f"Trace ended: maximum of {maxHops} hops reached.")

    # ################################################################################################################ #
    # IcmpHelperLibrary Public Functions                                                                               #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    #                                                                                                                  #
    # ################################################################################################################ #
    def sendPing(self, targetHost):
        print("ping Started...") if self.__DEBUG_IcmpHelperLibrary else 0
        self.__sendIcmpEchoRequest(targetHost)

    def traceRoute(self, targetHost):
        print("traceRoute Started...") if self.__DEBUG_IcmpHelperLibrary else 0
        self.__sendIcmpTraceRoute(targetHost)


# #################################################################################################################### #
# main()                                                                                                               #
#                                                                                                                      #
#                                                                                                                      #
#                                                                                                                      #
#                                                                                                                      #
# #################################################################################################################### #
def main():
    icmpHelperPing = IcmpHelperLibrary()


    # Choose one of the following by uncommenting out the line
    # icmpHelperPing.sendPing("200.10.227.250")
    # icmpHelperPing.sendPing("www.google.com")
    # icmpHelperPing.sendPing("gaia.cs.umass.edu")
    # icmpHelperPing.sendPing("127.0.0.1")
    # icmpHelperPing.traceRoute("200.10.227.250")
    # icmpHelperPing.traceRoute("164.151.129.20")
    # icmpHelperPing.traceRoute("122.56.99.243")
    # icmpHelperPing.traceRoute("127.0.0.1")
    # icmpHelperPing.traceRoute("gaia.cs.umass.edu")
    # icmpHelperPing.traceRoute("www.uct.ac.za")
    icmpHelperPing.traceRoute("www.ox.ac.uk")



if __name__ == "__main__":
    main()
