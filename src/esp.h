#pragma once
#include "memory.h"
#include <cstdint>

void ESP_Init(Memory* mem);
void ESP_ReadThreadFunc();
void ESP_Update();
void ESP_Render(int screenWidth, int screenHeight);
void ESP_NotifyMatchTransition();
bool ESP_Shutdown();
