cmake_minimum_required(VERSION 3.16)
project(rigmesh_bt_bridge LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

add_executable(rigmesh_bt_bridge rigmesh_bt_bridge.c)

if(WIN32)
    target_link_libraries(rigmesh_bt_bridge PRIVATE ws2_32)
    target_compile_definitions(rigmesh_bt_bridge PRIVATE _WIN32_WINNT=0x0A00 WIN32_LEAN_AND_MEAN)
else()
    find_package(Threads REQUIRED)
    target_link_libraries(rigmesh_bt_bridge PRIVATE Threads::Threads)
    target_compile_options(rigmesh_bt_bridge PRIVATE -Wall -Wextra -Wpedantic)
endif()

enable_testing()
add_test(NAME bt_bridge_self_test COMMAND rigmesh_bt_bridge --self-test)
