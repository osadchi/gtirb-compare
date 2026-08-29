cmake_minimum_required(VERSION 3.20)
project(gtirb_compare LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(GTIRB_SOURCE_DIR "Y:/gtirb" CACHE PATH "GTIRB source tree")
set(GTIRB_BUILD_DIR "Y:/gtirb-compare/gtirb-build-toolchain4" CACHE PATH
    "GTIRB build tree")

find_package(Protobuf CONFIG REQUIRED)

add_executable(gtirb-compare src/main.cpp)
target_compile_definitions(gtirb-compare PRIVATE
  GTIRB_WRAP_UTILS_IN_NAMESPACE NOMINMAX WIN32_LEAN_AND_MEAN)
target_include_directories(gtirb-compare PRIVATE
  "${GTIRB_SOURCE_DIR}/include"
  "${GTIRB_BUILD_DIR}/include")
target_link_libraries(gtirb-compare PRIVATE
  "${GTIRB_BUILD_DIR}/lib/gtirb.lib"
  protobuf::libprotobuf
  psapi)

add_custom_command(TARGET gtirb-compare POST_BUILD
  COMMAND ${CMAKE_COMMAND} -E copy_if_different
          "${GTIRB_BUILD_DIR}/bin/gtirb.dll"
          "$<TARGET_FILE_DIR:gtirb-compare>/gtirb.dll")
