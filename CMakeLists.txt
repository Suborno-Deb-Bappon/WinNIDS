cmake_minimum_required(VERSION 3.15)
project(WinNIDS CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Adjust these to your SDK path
set(NPCAP_INCLUDE "C:/Program Files/npcap-sdk/Include")
set(NPCAP_LIB "C:/Program Files/npcap-sdk/Lib/x64")

include_directories(include ${NPCAP_INCLUDE})
link_directories(${NPCAP_LIB})

file(GLOB SOURCES src/*.cpp)
add_executable(WinNIDS ${SOURCES})
target_link_libraries(WinNIDS wpcap Packet Ws2_32)
