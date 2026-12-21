
cmake_minimum_required(VERSION 3.1)

project(holodec VERSION 1.0 LANGUAGES CXX)

add_subdirectory(cyaml)

add_executable(holodec main3/main.cpp)

target_link_libraries(holodec PUBLIC cyaml)

target_include_directories(holodec
  PRIVATE $<TARGET_PROPERTY:cyaml,INTERFACE_INCLUDE_DIRECTORIES>)