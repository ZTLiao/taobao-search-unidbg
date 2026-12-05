package com.taobao.search.sign;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

class SgInitializationContractTest {
    @Test
    void acceptsOnlyNativeIntegerSuccess() {
        assertDoesNotThrow(() -> SecurityGuardEngine.requireInitializationSuccess(10101, 0));
        for (Object invalid : new Object[]{null, 1, -1, "0", false, 0L}) {
            assertThrows(IllegalStateException.class,
                    () -> SecurityGuardEngine.requireInitializationSuccess(10101, invalid));
        }
    }
}
