//예시
#pragma once

#include "posixthread.h"

class PosixTWorker : public PosixThread{
public:
	~PosixTWorker() override {
        stop_thread();
    }
private:
	bool setup() override;
	void cleanup() override;
	void thread_loop() override;
};
