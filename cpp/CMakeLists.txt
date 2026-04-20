# hashsig C++ port — scaffold only.
#
# This file exists so `cmake .` parses and so the tests/ directory
# has a home. No build targets are defined.

cmake_minimum_required(VERSION 3.20)

project(hashsig
    VERSION 0.0.0
    DESCRIPTION "UNAUDITED hash-based post-quantum signatures (scaffold)"
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

message(STATUS "hashsig C++: scaffold only. No build targets defined.")
