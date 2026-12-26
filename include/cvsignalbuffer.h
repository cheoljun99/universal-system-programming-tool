/*
 * CVSignalbuf: Condition Variable 기반  Producer Consumer Queue Wrapper
 *
 * 특징:
 *  - 외부에서 dequeue_wait 메서드 호출할 때 **while 루프로 반복 호출**해야 하며,
 *    이를 통해 스피리어스 웨이크업이나 간헐적 데이터 도착 상황에서도
 *    항상 안전하게 데이터를 처리할 수 있음을 보장한다.
 *  - wait 호출 직전에 프로듀서가 enqueue_wake() 또는 wake_all()을 수행하더라도,
 *    flag 확인 기반으로 건너뛰기 때문에 컨슈머는 wait에 빠지지 않고 즉시 처리 가능하다.
 *  - 내부 공유가능한 원형 버퍼 사용, 단일 다중 프로듀서 enqueue 지원
 *  - flag 기반 wake/notify로 lost wakeup 방지
 *  - enqueue_wake 호출 시 깨어난 컨슈머가 즉시 데이터 처리
 *  - wake_all 호출 시 모든 컨슈머 동시 깨움 가능
 *
 * 동작:
 *  - enqueue_wake(): 데이터 enqueue + flag 설정 + notify_one
 *  - wake_all(): 모든 대기 컨슈머 notify
 *  - dequeue_wait(): 데이터 있으면 즉시 반환, 없으면 while 루프를 통해 flag 확인 후 wait
 *
 * 안정성:
 *  - 데이터 폭주, 간헐적 도착 모두 안전하게 처리 가능
 *  - lost wakeup 없음, CPU 낭비 최소화
 */

 #pragma once

#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <memory>
#include <mutex>
#include <utility>

#include "signalbuffer.h"

class CVSignalbuffer : public SignalBuffer {
private:
    std::mutex mtx_;
    std::condition_variable cv_;

    // 0: 대기 가능, 1: 큐 재확인, 2: 종료
    int flag_;

public:
    CVSignalbuffer(std::unique_ptr<SharedBuffer> shared_buf)
        : SignalBuffer(std::move(shared_buf)), flag_(0) {}

    int32_t enqueue_wake(const uint8_t* data, size_t len) override {
        int32_t n = shared_buf_->enqueue(data, len);

        if (n >= 0) {
            std::unique_lock<std::mutex> lock(mtx_);
            if (flag_ == 0) {
                flag_ = 1;
            }
            lock.unlock();
            cv_.notify_one();
        }
        else {
            std::cout << "shared_buf_ is full\n";
            std::unique_lock<std::mutex> lock(mtx_);
            if (flag_ == 0) {
                flag_ = 1;
            }
            lock.unlock();
            cv_.notify_one();
        }

        return n;
    }

    // 풀 전체 종료 전용.
    void wake_all() override {
        std::unique_lock<std::mutex> lock(mtx_);
        flag_ = 2;
        lock.unlock();
        cv_.notify_all();
    }

    int32_t dequeue_wait(uint8_t* out, size_t len) override {
        std::unique_lock<std::mutex> lock(mtx_);

        int32_t n = shared_buf_->dequeue(out, len);
        if (n >= 0) return n;

        if (flag_ == 1) {
            flag_ = 0;
        }
        else if (flag_ == 0) {
            // 대기하는 동안 락을 풀고, 깨어나면 다시 잡아 조건을 확인한다.
            cv_.wait(lock, [this] { return flag_ != 0; });
        }

        // flag_가 2면 대기를 건너뛴다.
        return -1;
    }
};