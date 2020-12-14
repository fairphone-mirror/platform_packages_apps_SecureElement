package com.android.se.utility;

/**
 * Created by binjian.tu.hz on 12/1/16.
 */
public abstract class RunnableWithArgs implements Runnable {
    public abstract void setArgs(Object... args);
}
