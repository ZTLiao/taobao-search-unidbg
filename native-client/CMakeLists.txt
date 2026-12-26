cmake_minimum_required(VERSION 3.16)
project(mtop_h3_client C)

set(CMAKE_C_STANDARD 11)
set(ROOT ${CMAKE_CURRENT_SOURCE_DIR}/..)

add_executable(mtop_h3_client
  mtop_h3_client.c
  mtop_h3_client_cb.c
  common.c
)

set_target_properties(mtop_h3_client PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY ${ROOT}/target/h3-client
)

if(WIN32)
  # Windows 本机构建：使用预编译的 build-win 静态库（tools/build_mtop_h3_client.ps1）。
  add_definitions(-D_CRT_SECURE_NO_WARNINGS -DXQC_SYS_WINDOWS=1)
  target_include_directories(mtop_h3_client PRIVATE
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
  set(XQ_LIB      ${ROOT}/vendor/xquic/build-win/Release/xquic-static.lib)
  set(SSL_LIB     ${ROOT}/vendor/xquic/third_party/boringssl/build-win/Release/ssl.lib)
  set(CRYPTO_LIB  ${ROOT}/vendor/xquic/third_party/boringssl/build-win/Release/crypto.lib)
  set(EV_CORE     ${ROOT}/vendor/libevent/build-win/lib/Release/event_core.lib)
  set(EV_EXTRA    ${ROOT}/vendor/libevent/build-win/lib/Release/event_extra.lib)
  target_link_libraries(mtop_h3_client PRIVATE
    ${XQ_LIB} ${SSL_LIB} ${CRYPTO_LIB} ${EV_CORE} ${EV_EXTRA}
    ws2_32 crypt32 advapi32 user32 iphlpapi
  )
else()
  # Linux 容器构建（Dockerfile 多阶段）：先编译 BoringSSL 静态库并按 FindSSL.cmake
  # 约定放到 vendor/xquic/third_party/boringssl/build/{ssl,crypto}/Release/，
  # 再由本 CMakeLists 统一编译 libevent + xquic + mtop_h3_client。
  set(SSL_TYPE "boringssl" CACHE STRING "xquic SSL backend" FORCE)
  set(SSL_DIR "${ROOT}/vendor/xquic/third_party/boringssl" CACHE PATH "BoringSSL root" FORCE)

  set(EVENT__LIBRARY_TYPE STATIC CACHE STRING "" FORCE)
  set(EVENT__DISABLE_OPENSSL ON CACHE BOOL "" FORCE)
  set(EVENT__DISABLE_BENCHMARK ON CACHE BOOL "" FORCE)
  set(EVENT__DISABLE_TESTS ON CACHE BOOL "" FORCE)
  set(EVENT__DISABLE_SAMPLES ON CACHE BOOL "" FORCE)
  set(EVENT__DISABLE_THREAD_SUPPORT OFF CACHE BOOL "" FORCE)

  add_subdirectory(${ROOT}/vendor/libevent ${CMAKE_BINARY_DIR}/libevent EXCLUDE_FROM_ALL)
  add_subdirectory(${ROOT}/vendor/xquic ${CMAKE_BINARY_DIR}/xquic EXCLUDE_FROM_ALL)

  target_include_directories(mtop_h3_client PRIVATE
    ${ROOT}/vendor/xquic/include
    ${ROOT}/vendor/xquic/src
    ${ROOT}/vendor/xquic/src/http3
    ${ROOT}/vendor/xquic/tests
    ${ROOT}/vendor/xquic/demo
    ${ROOT}/vendor/xquic/third_party/boringssl/include
    ${ROOT}/vendor/libevent/include
    ${CMAKE_CURRENT_SOURCE_DIR}
  )
  target_link_libraries(mtop_h3_client PRIVATE
    xquic-static
    ${SSL_DIR}/build/ssl/Release/libssl.a
    ${SSL_DIR}/build/crypto/Release/libcrypto.a
    event_core event_extra
    pthread dl m
  )
endif()
