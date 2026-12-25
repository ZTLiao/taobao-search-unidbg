package com.github.unidbg.linux.android;

import com.github.unidbg.AndroidEmulator;

/** 与 AndroidEmulatorBuilder 相同，但 build() 产出 DeterministicARM64Emulator。 */
public class DeterministicEmulatorBuilder extends AndroidEmulatorBuilder {

    public static DeterministicEmulatorBuilder for64Bit() {
        return new DeterministicEmulatorBuilder(true);
    }

    protected DeterministicEmulatorBuilder(boolean is64Bit) {
        super(is64Bit);
    }

    @Override
    public AndroidEmulator build() {
        return is64Bit
                ? new DeterministicARM64Emulator(processName, rootDir, backendFactories)
                : super.build();
    }
}
