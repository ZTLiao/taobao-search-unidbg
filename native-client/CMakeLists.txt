cmake_minimum_required(VERSION 3.10)
project(mtop_h3_client C)

set(CMAKE_C_STANDARD 11)
add_definitions(-D_CRT_SECURE_NO_WARNINGS -DXQC_SYS_WINDOWS=1)

set(ROOT ${CMAKE_CURRENT_SOURCE_DIR}/..)

# 头文件目录
set(INC_DIRS
  ${ROOT}/vendor/xquic/include
  ${ROOT}/vendor/xquic/src
  ${ROOT}/vendor/xquic/src/http3
  ${ROOT}/vendor/xquic/tests
  ${ROOT}/vendor/xquic/demo
  ${ROOT}/vendor/xquic/third_party/boringssl/include
  ${ROOT}/vendor/libevent/include
  ${ROOT}/vendor/libevent/build-win/include
  ${CMAKE_CURRENT_SOURCE_DIR}
)
include_directories(${INC_DIRS})

# 静态库
set(XQ_LIB   ${ROOT}/vendor/xquic/build-win/Release/xquic-static.lib)
set(SSL_LIB  ${ROOT}/vendor/xquic/third_party/boringssl/build-win/Release/ssl.lib)
set(CRYPTO_LIB ${ROOT}/vendor/xquic/third_party/boringssl/build-win/Release/crypto.lib)
set(EV_CORE  ${ROOT}/vendor/libevent/build-win/lib/Release/event_core.lib)
set(EV_EXTRA ${ROOT}/vendor/libevent/build-win/lib/Release/event_extra.lib)

add_executable(mtop_h3_client
  mtop_h3_client.c
  mtop_h3_client_cb.c
  common.c
)

target_link_libraries(mtop_h3_client
  ${XQ_LIB} ${SSL_LIB} ${CRYPTO_LIB} ${EV_CORE} ${EV_EXTRA}
  ws2_32 crypt32 advapi32 user32 iphlpapi
)

set_target_properties(mtop_h3_client PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY ${ROOT}/target/h3-client
  RUNTIME_OUTPUT_DIRECTORY_RELEASE ${ROOT}/target/h3-client
)
