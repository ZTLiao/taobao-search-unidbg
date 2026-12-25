package com.github.unidbg.linux.android;

import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.linux.DeterministicARM64SyscallHandler;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.unix.UnixSyscallHandler;

import java.io.File;
import java.util.Collection;

/**
 * 使用 DeterministicARM64SyscallHandler 的 emulator，用于固定熵 A/B trace。
 * 仅当 -Dsg.fixed.random.seed 设置时 handler 内部才真正固定，否则行为等价原生。
 */
public class DeterministicARM64Emulator extends AndroidARM64Emulator {

    protected DeterministicARM64Emulator(String processName, File rootDir,
                                         Collection<BackendFactory> backendFactories) {
        super(processName, rootDir, backendFactories);
    }

    @Override
    protected UnixSyscallHandler<AndroidFileIO> createSyscallHandler(SvcMemory svcMemory) {
        return new DeterministicARM64SyscallHandler(svcMemory);
    }
}
