
cmake_minimum_required(VERSION 3.1)

add_library(cyaml STATIC
    src/data.h
    src/free.c
    src/load.c
    src/mem.c
    src/mem.h
    src/save.c
    src/utf8.c
    src/utf8.h
    src/util.c
    src/util.h
)

target_include_directories(cyaml PRIVATE src)
target_include_directories(cyaml PUBLIC include)

set_target_properties(cyaml PROPERTIES LINKER_LANGUAGE CXX)