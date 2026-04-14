cmake_minimum_required(VERSION 4.2)
project(NTPClient C)

set(CMAKE_C_STANDARD 11)

add_library(NTPClient STATIC
        util.c
        util.h
        sntp.c
        sntp.h)
