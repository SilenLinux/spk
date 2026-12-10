cmake_minimum_required(VERSION 3.20)

project(spk VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(spk_version INTERFACE)
target_include_directories(spk_version INTERFACE include)

add_executable(spk src/main.cpp)
target_link_libraries(spk PRIVATE spk_version)
target_compile_options(spk PRIVATE -Wall -Wextra -Wpedantic)

include(CTest)
if(BUILD_TESTING)
    add_test(
        NAME spk-cli-smoke
        COMMAND "${CMAKE_CURRENT_SOURCE_DIR}/tests/cli_smoke.sh" "$<TARGET_FILE:spk>"
    )
endif()
