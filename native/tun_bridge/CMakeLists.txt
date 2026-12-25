cmake_minimum_required(VERSION 3.16)
project(rigmesh_tun_bridge LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

add_executable(rigmesh_tun_bridge rigmesh_tun_bridge.c)

if(WIN32)
    target_link_libraries(rigmesh_tun_bridge PRIVATE ws2_32)
    target_compile_definitions(rigmesh_tun_bridge PRIVATE _WIN32_WINNT=0x0A00 WIN32_LEAN_AND_MEAN)
else()
    target_compile_options(rigmesh_tun_bridge PRIVATE -Wall -Wextra -Wpedantic)
endif()

enable_testing()
add_test(NAME tun_bridge_self_test COMMAND rigmesh_tun_bridge --self-test)
