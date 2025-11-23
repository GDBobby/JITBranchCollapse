cmake_minimum_required(VERSION 3.22)

project(testing-jit)

include(./.env.cmake OPTIONAL RESULT_VARIABLE LOCAL_ENV)
message(STATUS "Local .env.cmake: ${LOCAL_ENV}")

message(STATUS "Project source dir : ${PROJECT_SOURCE_DIR}")
message(STATUS "CMake current list dir : ${CMAKE_CURRENT_LIST_DIR}")
message(STATUS "~~~ CURRENT SOURCE DIR : ${CMAKE_CURRENT_SOURCE_DIR}")
message(STATUS "project name : ${PROJECT_NAME}")
message(STATUS "build location : ${CMAKE_CURRENT_BINARY_DIR}")

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(PROJECT_IS_TOP_LEVEL OFF)
if(CMAKE_CURRENT_SOURCE_DIR STREQUAL CMAKE_SOURCE_DIR)
    set(PROJECT_IS_TOP_LEVEL ON)
endif()


file(GLOB_RECURSE SOURCES ${PROJECT_SOURCE_DIR}/src/*.cpp ${PROJECT_SOURCE_DIR}/src/*.c)
file(GLOB_RECURSE HEADER_FILES ${PROJECT_SOURCE_DIR}/include/*.h ${PROJECT_SOURCE_DIR}/include/*.hpp)


include(FetchContent)
if(POLICY CMP0077)
	cmake_policy(SET CMP0077 NEW)
endif()

FetchContent_Declare(
	capstone
	GIT_REPOSITORY https://github.com/capstone-engine/capstone
	SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/external/capstone"
	GIT_BRANCH main
)
FetchContent_MakeAvailable(capstone)

add_executable(${PROJECT_NAME} ${SOURCES} ${HEADER_FILES})

message(STATUS "lib - ${capstone_BINARY_DIR} : include - ${capstone_SOURCE_DIR}")

target_include_directories(${PROJECT_NAME} PUBLIC
	${capstone_SOURCE_DIR}
)
target_link_directories(${PROJECT_NAME} PUBLIC
	${capstone_BINARY_DIR}
)

target_link_libraries(${PROJECT_NAME} PUBLIC
	capstone
)

set_target_properties(${PROJECT_NAME}
    PROPERTIES
    DEBUG_POSTFIX "-d"  # Appends "-d" in Debug mode
    RELEASE_POSTFIX ""   # No postfix in Release mode
)

source_group(TREE ${CMAKE_CURRENT_SOURCE_DIR} FILES ${SOURCES} ${HEADER_FILES})