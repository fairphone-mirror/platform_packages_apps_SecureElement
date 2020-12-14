package com.android.se.utility;


import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

/**
 * Created by binjian.tu.hz on 11/26/16.
 */
public final class ExecutorPoolCenter {

    private final ExecutorService mMultiThreadExecutor = Executors.newFixedThreadPool(2);
    private final ExecutorService mSingleThreadExecutor = Executors.newSingleThreadExecutor();
    private final Object mLock = new Object();

    public static ExecutorPoolCenter sInstance = new ExecutorPoolCenter();

    public static ExecutorPoolCenter getInstance() {
        /**
         *  No need to sync because static object has already been
         *  created when class is loaded and
         *  the object will never be changed during its lifecycle.
        synchronized (ExecutorPoolCenter.class) {
            return sInstance;
        }*/
        return sInstance;
    }

    public ExecutorService getThreadPool() {
        return mSingleThreadExecutor;
    }

    private static final class QueueCall<T> implements Callable<T> {
        private final Object mLock;
        private final Callable<T> mCallable;

        public QueueCall(Object lock, Callable<T> callable) {
            mLock = lock;
            mCallable = callable;
        }

        @Override
        public T call() throws Exception {
            synchronized (mLock) {
                return mCallable.call();
            }
        }
    }

    private static final class QueueRunnable implements Runnable {
        private final Object mLock;
        private final Runnable mRunnable;

        public QueueRunnable(Object lock, Runnable runnable) {
            this.mLock = lock;
            this.mRunnable = runnable;
        }

        @Override
        public void run() {
            synchronized (mLock) {
                mRunnable.run();
            }
        }
    }

    public <T> Future<T> submitToSingleThreadPool(Callable<T> callable) {
        return mSingleThreadExecutor.submit(new QueueCall<T>(mLock, callable));
    }

    public void submitToSingleThreadPool(Runnable runnable) {
        mSingleThreadExecutor.submit(runnable);
    }

    public void submitToMultiThreadPool(Runnable runnable) {
        mMultiThreadExecutor.submit(runnable);
    }

    public Object getLock() {
        return mLock;
    }

}
